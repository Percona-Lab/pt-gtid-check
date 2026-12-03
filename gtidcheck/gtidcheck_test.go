package gtidcheck

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/Percona-Lab/pt-gtid-check/gtid"
	"github.com/Percona-Lab/pt-gtid-check/topology"
)

const (
	uA = "aaaaaaaa-0000-0000-0000-000000000001"
	uB = "bbbbbbbb-0000-0000-0000-000000000002"
	uC = "cccccccc-0000-0000-0000-000000000003"
)

var serverIDs = map[string]int64{}

func addr(host string) topology.Addr { return topology.Addr{Host: host, Port: 3306} }

func mysql(host, uuid, executed, purged string, chans ...Channel) *Server {
	if _, ok := serverIDs[host]; !ok {
		serverIDs[host] = int64(len(serverIDs) + 1)
	}
	st := State{Flavor: MySQL, Version: "8.0.36", V: [3]int{8, 0, 36}, ServerID: serverIDs[host], ServerUUID: uuid,
		Vars:     map[string]string{"gtid_mode": "ON", "enforce_gtid_consistency": "ON", "log_bin": "ON", "log_replica_updates": "ON"},
		Executed: gtid.MustParseSet(executed), Purged: gtid.MustParseSet(purged), Channels: chans}
	return &Server{Member: topology.Member{Node: topology.Node{Alias: host + ":3306", Addr: addr(host)}}, State: st}
}

func channel(source string) Channel {
	return Channel{Source: addr(source), IORunning: "Yes", SQLRunning: "Yes", Lag: 0, AutoPosition: true}
}

func analyze(t *testing.T, servers []*Server, o Options) []Finding {
	t.Helper()
	o.Matcher = topology.NewMatcher(context.Background())
	if o.MaxInject == 0 {
		o.MaxInject = 1000
	}
	return Analyze(servers, topology.Topology{}, o)
}

func find(fs []Finding, code string) *Finding {
	for i := range fs {
		if fs[i].Code == code {
			return &fs[i]
		}
	}
	return nil
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code+"@"+f.Server)
	}
	return out
}

func TestHealthy(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", uA+":1-10")
	r := mysql("10.0.0.2", uB, uA+":1-100", "", channel("10.0.0.1"))
	if fs := analyze(t, []*Server{p, r}, Options{}); len(fs) != 0 {
		t.Fatalf("findings: %v", codes(fs))
	}
}

func TestErrantTransactions(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	r := mysql("10.0.0.2", uB, uA+":1-100,"+uB+":1-2", "", channel("10.0.0.1"))
	r2 := mysql("10.0.0.3", uC, uA+":1-100,"+uB+":1-2", "", channel("10.0.0.2"))
	fs := analyze(t, []*Server{p, r, r2}, Options{})
	if len(fs) != 1 || fs[0].Code != "errant-transactions" || fs[0].Server != "10.0.0.2:3306" || fs[0].Severity != Critical {
		t.Fatalf("findings: %v", codes(fs))
	}
	f := fs[0]
	if f.Details[0] != "errant: "+uB+":1-2" || !strings.Contains(f.Details[1], "own server_uuid") {
		t.Errorf("details %v", f.Details)
	}
	inject := f.Fixes[0]
	want := []string{"SET GTID_NEXT = '" + uB + ":1'", "BEGIN", "COMMIT", "SET GTID_NEXT = '" + uB + ":2'", "BEGIN", "COMMIT",
		"SET GTID_NEXT = 'AUTOMATIC'"}
	if !inject.Executable || inject.Server != "10.0.0.1:3306" || !reflect.DeepEqual(inject.Statements, want) {
		t.Errorf("inject fix: %+v", inject)
	}
	remove := f.Fixes[1]
	if remove.Executable || remove.Statements[1] != "RESET MASTER" || remove.Statements[2] != "SET GLOBAL gtid_purged = '"+uA+":1-100'" {
		t.Errorf("remove fix: %+v", remove)
	}
	// Too many to inject.
	fs = analyze(t, []*Server{p, r}, Options{MaxInject: 1})
	if fs[0].Fixes[0].Executable || !strings.Contains(fs[0].Fixes[0].Why, "--max-inject") {
		t.Errorf("max-inject: %+v", fs[0].Fixes[0])
	}
	// A read-only primary.
	p.State.Vars["super_read_only"] = "ON"
	fs = analyze(t, []*Server{p, r}, Options{})
	if fs[0].Fixes[0].Executable {
		t.Error("inject on a read-only server")
	}
}

func TestErrantConfirmedWithFreshSource(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	r := mysql("10.0.0.2", uB, uA+":1-101", "", channel("10.0.0.1"))
	refreshed := 0
	refresh := func(s *Server) (State, error) {
		refreshed++
		st := s.State
		st.Executed = gtid.MustParseSet(uA + ":1-101") // committed after the first read
		return st, nil
	}
	fs := analyze(t, []*Server{p, r}, Options{Refresh: refresh, Retries: 3})
	if len(fs) != 0 || refreshed != 1 {
		t.Fatalf("findings %v, refreshed %d", codes(fs), refreshed)
	}
}

func TestCircularReplication(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-10,"+uB+":1-5", "", channel("10.0.0.2"))
	r := mysql("10.0.0.2", uB, uA+":1-8,"+uB+":1-5", "", channel("10.0.0.1"))
	if fs := analyze(t, []*Server{p, r}, Options{}); len(fs) != 0 {
		t.Fatalf("own writes in a circle are not errant: %v", codes(fs))
	}
	// A third server's transactions on one side only are errant.
	p.State.Executed = p.State.Executed.Union(gtid.MustParseSet(uC + ":1"))
	fs := analyze(t, []*Server{p, r}, Options{})
	if f := find(fs, "errant-transactions"); f == nil || f.Server != "10.0.0.1:3306" || f.Details[0] != "errant: "+uC+":1" {
		t.Fatalf("findings %v", codes(fs))
	}
}

func TestGaleraPeers(t *testing.T) {
	n1 := mysql("10.0.1.1", uA, uC+":1-50", "")
	n2 := mysql("10.0.1.2", uB, uC+":1-50,"+uB+":1", "")
	n1.ClusterName, n2.ClusterName = "pxc", "pxc"
	n1.State.Galera, n2.State.Galera = true, true
	n2.State.ServerID = n1.State.ServerID // Galera peers may share a server_id
	n2.State.Vars["log_replica_updates"] = "OFF"
	r := mysql("10.0.1.3", "dddddddd-0000-0000-0000-000000000004", uC+":1-50", "", channel("10.0.1.2"))
	fs := analyze(t, []*Server{n1, n2, r}, Options{})
	got := codes(fs)
	want := []string{"errant-transactions@10.0.1.2:3306", "log-replica-updates@10.0.1.2:3306"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if fs[0].Fixes[0].Executable {
		t.Error("injecting on a Galera node should be by hand")
	}
	if fs[1].Severity != Critical {
		t.Error("log_replica_updates off on a Galera node with replicas is critical")
	}
}

func TestPurgedTransactions(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", uA+":1-50")
	r := mysql("10.0.0.2", uB, uA+":30-100", "", channel("10.0.0.1"))
	fs := analyze(t, []*Server{p, r}, Options{})
	f := find(fs, "purged-transactions")
	if f == nil || f.Severity != Warning || f.Details[0] != "missing: "+uA+":1-29" {
		t.Fatalf("findings %v", codes(fs))
	}
	if f.Fixes[1].Statements[0] != "SET GLOBAL gtid_purged = '+"+uA+":1-29'" || f.Fixes[1].Executable {
		t.Errorf("fix %+v", f.Fixes[1])
	}
	// MySQL 5.7 cannot add to gtid_purged: it resets it to gtid_executed plus the gap, read when the threads stop.
	r.State.V, r.State.Version = [3]int{5, 7, 44}, "5.7.44"
	f = find(analyze(t, []*Server{p, r}, Options{}), "purged-transactions")
	want := []string{"STOP SLAVE", "SET @gtids = CONCAT_WS(',', NULLIF(@@GLOBAL.gtid_executed, ''), '" + uA + ":1-29')",
		"RESET MASTER", "SET GLOBAL gtid_purged = @gtids", "START SLAVE"}
	if !reflect.DeepEqual(f.Fixes[1].Statements, want) || f.Fixes[1].Executable {
		t.Errorf("5.7 fix %+v", f.Fixes[1])
	}
	r.State.V, r.State.Version = [3]int{8, 0, 36}, "8.0.36"
	// The retrieved transactions count too.
	r.State.Channels[0].Retrieved = gtid.MustParseSet(uA + ":1-29")
	if fs := analyze(t, []*Server{p, r}, Options{}); find(fs, "purged-transactions") != nil {
		t.Error("retrieved transactions are not missing")
	}
	// Stopped: critical. Without auto-positioning, the auto-position fix cannot run.
	r.State.Channels[0] = Channel{Source: addr("10.0.0.1"), IORunning: "No", SQLRunning: "Yes", IOErrno: 13114,
		IOError: "Got fatal error 1236 from source when reading data from binary log: 'Cannot replicate because the source purged required binary logs.'"}
	fs = analyze(t, []*Server{p, r}, Options{})
	if f := find(fs, "io-error"); f == nil || !strings.Contains(f.Explain, "purged") {
		t.Errorf("io-error: %v", codes(fs))
	}
	if f := find(fs, "auto-position"); f == nil || f.Fixes[0].Executable {
		t.Errorf("auto-position: %+v", f)
	}
}

func TestAutoPosition(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	c := channel("10.0.0.1")
	c.AutoPosition, c.Name = false, "east"
	r := mysql("10.0.0.2", uB, uA+":1-100", "", c)
	fs := analyze(t, []*Server{p, r}, Options{})
	f := find(fs, "auto-position")
	want := []string{"STOP REPLICA FOR CHANNEL 'east'", "CHANGE REPLICATION SOURCE TO SOURCE_AUTO_POSITION = 1 FOR CHANNEL 'east'",
		"START REPLICA FOR CHANNEL 'east'"}
	if f == nil || !f.Fixes[0].Executable || !reflect.DeepEqual(f.Fixes[0].Statements, want) {
		t.Fatalf("%+v", f)
	}
	r.State.V, r.State.Version = [3]int{5, 7, 44}, "5.7.44"
	f = find(analyze(t, []*Server{p, r}, Options{}), "auto-position")
	want = []string{"STOP SLAVE FOR CHANNEL 'east'", "CHANGE MASTER TO MASTER_AUTO_POSITION = 1 FOR CHANNEL 'east'", "START SLAVE FOR CHANNEL 'east'"}
	if !reflect.DeepEqual(f.Fixes[0].Statements, want) {
		t.Fatalf("5.7: %v", f.Fixes[0].Statements)
	}
}

func TestSQLError(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	c := channel("10.0.0.1")
	c.SQLRunning, c.SQLErrno = "No", 1062
	c.SQLError = "Coordinator stopped because there were error(s) in the worker(s). The most recent failure being: Worker 1 failed executing transaction '" + uA + ":101' at source log binlog.000002, end_log_pos 1234. See error log and/or performance_schema.replication_applier_status_by_worker table for more details about this failure or others, if any."
	c.FailedGTID = uA + ":101"
	r := mysql("10.0.0.2", uB, uA+":1-100", "", c)
	fs := analyze(t, []*Server{p, r}, Options{})
	f := find(fs, "sql-error")
	want := []string{"SET GTID_NEXT = '" + uA + ":101'", "BEGIN", "COMMIT", "SET GTID_NEXT = 'AUTOMATIC'", "START REPLICA SQL_THREAD"}
	if f == nil || !f.Fixes[0].Inject || !f.Fixes[0].Executable || !reflect.DeepEqual(f.Fixes[0].Statements, want) {
		t.Fatalf("%+v", f)
	}
	if !strings.Contains(f.Explain, "Duplicate key") {
		t.Errorf("explain: %q", f.Explain)
	}
	// A lock wait timeout is retried.
	r.State.Channels[0].SQLErrno = 1205
	f = find(analyze(t, []*Server{p, r}, Options{}), "sql-error")
	if f.Fixes[0].Inject || f.Fixes[0].Statements[0] != "START REPLICA SQL_THREAD" {
		t.Errorf("1205: %+v", f.Fixes[0])
	}
	// Error code only in the message.
	if e := explainSQL(1756, "... Error_code: 1032; handler error HA_ERR_KEY_NOT_FOUND"); e.kind != kindData {
		t.Errorf("1032 in message: %v", e)
	}
}

func TestStoppedThreadsAndLag(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	c := channel("10.0.0.1")
	c.IORunning, c.SQLRunning = "No", "No"
	r := mysql("10.0.0.2", uB, uA+":1-100", "", c)
	got := codes(analyze(t, []*Server{p, r}, Options{}))
	if !reflect.DeepEqual(got, []string{"io-stopped@10.0.0.2:3306", "sql-stopped@10.0.0.2:3306"}) {
		t.Fatalf("got %v", got)
	}
	c = channel("10.0.0.1")
	c.Lag, c.Retrieved = 900, gtid.MustParseSet(uA+":1-150")
	r.State.Channels = []Channel{c}
	f := find(analyze(t, []*Server{p, r}, Options{MaxLag: 300}), "lag")
	if f == nil || f.Details[0] != "50 transactions received but not applied yet" {
		t.Fatalf("%+v", f)
	}
}

func TestSettingsAndDuplicates(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	p.State.Vars["gtid_mode"] = "OFF_PERMISSIVE"
	r := mysql("10.0.0.2", uA, uA+":1-100", "", channel("10.0.0.1")) // cloned: same UUID
	r.State.ServerID = p.State.ServerID
	r.State.Vars["log_replica_updates"] = "OFF"
	got := codes(analyze(t, []*Server{p, r}, Options{}))
	want := []string{"duplicate-server-uuid@10.0.0.1:3306, 10.0.0.2:3306", "duplicate-server-id@10.0.0.1:3306, 10.0.0.2:3306",
		"gtid-mode@10.0.0.1:3306", "log-replica-updates@10.0.0.2:3306"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func mariadb(host string, serverID int64, binlogState, slavePos string, chans ...Channel) *Server {
	st := State{Flavor: MariaDB, Version: "10.11.6-MariaDB", V: [3]int{10, 11, 6}, ServerID: serverID,
		Vars:     map[string]string{"log_bin": "ON", "log_slave_updates": "ON", "gtid_strict_mode": "ON", "gtid_domain_id": "0"},
		Channels: chans}
	st.BinlogState, _ = gtid.ParseList(binlogState)
	st.BinlogPos, _ = gtid.ParsePos(binlogState)
	st.SlavePos = gtid.MustParsePos(slavePos)
	st.CurrentPos = st.BinlogPos
	return &Server{Member: topology.Member{Node: topology.Node{Alias: host + ":3306", Addr: addr(host)}}, State: st}
}

func mariaChannel(source string) Channel {
	return Channel{Source: addr(source), IORunning: "Yes", SQLRunning: "Yes", UsingGTID: "Slave_Pos"}
}

func TestMariaDB(t *testing.T) {
	p := mariadb("10.0.2.1", 1, "0-1-100", "")
	r := mariadb("10.0.2.2", 2, "0-1-100", "0-1-100", mariaChannel("10.0.2.1"))
	if fs := analyze(t, []*Server{p, r}, Options{}); len(fs) != 0 {
		t.Fatalf("healthy: %v", codes(fs))
	}

	// A local write on the replica, then more replicated transactions (same sequence numbers).
	r = mariadb("10.0.2.2", 2, "0-2-101,0-1-101", "0-1-101", mariaChannel("10.0.2.1"))
	p = mariadb("10.0.2.1", 1, "0-1-101", "")
	r.State.Vars["gtid_strict_mode"] = "OFF"
	fs := analyze(t, []*Server{p, r}, Options{})
	f := find(fs, "errant-transactions")
	if f == nil || !strings.Contains(f.Details[0], "0-2-101") {
		t.Fatalf("errant: %v", codes(fs))
	}
	if s := find(fs, "gtid-strict-mode"); s == nil || s.Fixes[0].Executable {
		t.Errorf("strict mode fix must wait for the errant transactions: %+v", s)
	}

	// The source purged binary logs the replica needs.
	p = mariadb("10.0.2.1", 1, "0-1-200", "")
	p.State.OldestBinlog, p.State.OldestBinlogGTIDs, p.State.OldestBinlogKnown = "mysql-bin.000009", gtid.MustParsePos("0-1-150"), true
	c := mariaChannel("10.0.2.1")
	c.Name, c.UsingGTID, c.IORunning = "east", "No", "No"
	c.SQLRunning, c.SQLErrno, c.SQLError = "No", 1032, "Could not execute Delete_rows_v1 event on table db.t; Can't find record in 't', Gtid 0-1-120, Internal MariaDB error code: 1032"
	c.FailedGTID = "0-1-120"
	r = mariadb("10.0.2.2", 2, "0-1-119", "0-1-119", c)
	fs = analyze(t, []*Server{p, r}, Options{})
	if find(fs, "purged-transactions") != nil {
		t.Error("purged is checked only for GTID replication")
	}
	sq := find(fs, "sql-error")
	want := []string{"SET @@SESSION.default_master_connection = 'east'", "SET GLOBAL sql_slave_skip_counter = 1", "START SLAVE 'east' SQL_THREAD"}
	if sq == nil || !reflect.DeepEqual(sq.Fixes[0].Statements, want) {
		t.Fatalf("skip: %+v", sq)
	}
	ap := find(fs, "auto-position")
	if ap == nil || ap.Fixes[0].Statements[1] != "CHANGE MASTER 'east' TO MASTER_USE_GTID = slave_pos" {
		t.Fatalf("auto-position: %+v", ap)
	}
	r.State.Channels[0].UsingGTID = "Slave_Pos"
	fs = analyze(t, []*Server{p, r}, Options{})
	if f := find(fs, "purged-transactions"); f == nil || !strings.Contains(f.Details[0], "domain 0") {
		t.Fatalf("purged: %v", codes(fs))
	}
}

func TestVersionAndSyntax(t *testing.T) {
	if v := ParseVersion("8.0.45-36.1"); v != [3]int{8, 0, 45} {
		t.Error(v)
	}
	if v := ParseVersion("10.11.6-MariaDB-log"); v != [3]int{10, 11, 6} {
		t.Error(v)
	}
	st := State{Flavor: MySQL, V: [3]int{8, 4, 0}}
	if resetBinlogsStatement(st) != "RESET BINARY LOGS AND GTIDS" {
		t.Error("8.4 reset")
	}
	st.V = [3]int{8, 0, 30}
	if resetBinlogsStatement(st) != "RESET MASTER" || stopStatement(st, "SQL_THREAD", Channel{}) != "STOP REPLICA SQL_THREAD" {
		t.Error("8.0")
	}
	if quoteString(`a'b\c`) != `'a\'b\\c'` {
		t.Error(quoteString(`a'b\c`))
	}
}

// GTIDs matter only for asynchronous replication: a Galera cluster replicates between its nodes without them.
func TestGTIDModeOnlyForAsync(t *testing.T) {
	node := func(host, uuid string) *Server {
		n := mysql(host, uuid, "", "")
		n.ClusterName, n.State.Galera = "pxc", true
		n.State.Vars["gtid_mode"], n.State.Vars["enforce_gtid_consistency"] = "OFF", "OFF"
		return n
	}
	n1, n2, n3 := node("10.0.1.1", uA), node("10.0.1.2", uB), node("10.0.1.3", uC)
	n2.State.ServerID, n3.State.ServerID = n1.State.ServerID, n1.State.ServerID
	severities := func(fs []Finding) map[string]Severity {
		out := map[string]Severity{}
		for _, f := range fs {
			if f.Code == "gtid-mode" {
				out[f.Server] = f.Severity
			}
		}
		return out
	}
	// A cluster on its own: only notes, so the check exits 0.
	fs := analyze(t, []*Server{n1, n2, n3}, Options{})
	for _, f := range fs {
		if f.Severity != Info {
			t.Errorf("cluster alone: %s %s is %v", f.Server, f.Code, f.Severity)
		}
	}
	if got := severities(fs); len(got) != 3 || !strings.Contains(find(fs, "gtid-mode").Title, "fine without asynchronous replication") {
		t.Fatalf("cluster alone: %v", got)
	}
	if f := find(fs, "gtid-mode"); len(f.Fixes) != 0 {
		t.Errorf("cluster alone: nothing to fix, got %+v", f.Fixes)
	}
	// An async replica of node 1: critical on node 1 and the replica, a warning on the other nodes.
	r := mysql("10.0.2.1", "dddddddd-0000-0000-0000-000000000004", "", "", channel("10.0.1.1"))
	r.State.Vars["gtid_mode"] = "OFF"
	got := severities(analyze(t, []*Server{n1, n2, n3, r}, Options{}))
	want := map[string]Severity{"10.0.1.1:3306": Critical, "10.0.2.1:3306": Critical, "10.0.1.2:3306": Warning, "10.0.1.3:3306": Warning}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("with a replica: got %v, want %v", got, want)
	}
	if f := find(analyze(t, []*Server{n1, n2, n3, r}, Options{}), "gtid-mode"); !strings.Contains(f.Fixes[0].Title, "every node of the cluster") {
		t.Errorf("PXC fix: %q", f.Fixes[0].Title)
	}
	// A standalone server with GTIDs off: a note.
	s := mysql("10.0.3.1", uA, "", "")
	s.State.Vars["gtid_mode"] = "OFF"
	if f := find(analyze(t, []*Server{s}, Options{}), "gtid-mode"); f == nil || f.Severity != Info {
		t.Errorf("standalone: %+v", f)
	}
}

// Local writes on a PXC node: the async replicas of the other nodes can mark them as done without touching the cluster.
func TestErrantOnClusterNodeFixedOnReplica(t *testing.T) {
	n1 := mysql("10.0.1.1", uA, uC+":1-50", "")
	n2 := mysql("10.0.1.2", uB, uC+":1-50,"+uB+":1-2", "") // two local writes (wsrep_on=OFF)
	n1.ClusterName, n2.ClusterName = "pxc", "pxc"
	n1.State.Galera, n2.State.Galera = true, true
	n2.State.ServerID = n1.State.ServerID
	n1.State.Vars["super_read_only"] = "OFF"
	r := mysql("10.0.2.1", "dddddddd-0000-0000-0000-000000000004", uC+":1-50", "", channel("10.0.1.1"))
	r.State.Vars["super_read_only"] = "ON" // an empty transaction commits under super_read_only
	fs := analyze(t, []*Server{n1, n2, r}, Options{})
	e := find(fs, "errant-transactions")
	if e == nil || e.Server != "10.0.1.2:3306" || e.Fixes[0].Executable {
		t.Fatalf("errant on the node: %+v", e)
	}
	if last := e.Fixes[len(e.Fixes)-1]; !strings.Contains(last.Title, "mark them as done on its 1 async replica") {
		t.Errorf("pointer fix: %q", last.Title)
	}
	u := find(fs, "errant-upstream")
	want := []string{"SET GTID_NEXT = '" + uB + ":1'", "BEGIN", "COMMIT", "SET GTID_NEXT = '" + uB + ":2'", "BEGIN", "COMMIT", "SET GTID_NEXT = 'AUTOMATIC'"}
	if u == nil || u.Server != "10.0.2.1:3306" || u.Severity != Warning || !u.Fixes[0].Executable || !u.Fixes[0].Inject ||
		!reflect.DeepEqual(u.Fixes[0].Statements, want) || u.Fixes[0].Target.Addr.Host != "10.0.2.1" {
		t.Fatalf("errant-upstream: %+v", u)
	}
	// Once the replica has them, nothing is left to do there.
	r.State.Executed = gtid.MustParseSet(uC + ":1-50," + uB + ":1-2")
	if u := find(analyze(t, []*Server{n1, n2, r}, Options{}), "errant-upstream"); u != nil {
		t.Errorf("done: %+v", u)
	}
	// A replica of the node with the local writes gets them by replication: no skip offered.
	r.State.Executed = gtid.MustParseSet(uC + ":1-50")
	r.State.Channels = []Channel{channel("10.0.1.2")}
	if u := find(analyze(t, []*Server{n1, n2, r}, Options{}), "errant-upstream"); u != nil {
		t.Errorf("replica of the node itself: %+v", u)
	}
}

// --execute never writes or changes a setting on a Galera/PXC node.
func TestGaleraGuard(t *testing.T) {
	for stmts, want := range map[string]bool{
		"START REPLICA SQL_THREAD FOR CHANNEL 'x'":                                     true,
		"STOP SLAVE|CHANGE MASTER TO MASTER_AUTO_POSITION = 1|START SLAVE":             true,
		"CHANGE MASTER 'a' TO MASTER_USE_GTID = slave_pos":                             true,
		"SET GTID_NEXT = 'x:1'|BEGIN|COMMIT|SET GTID_NEXT = 'AUTOMATIC'|START REPLICA": false,
		"SET GLOBAL gtid_strict_mode = ON":                                             false,
		"CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'evil'":                            false,
		"STOP REPLICA|RESET BINARY LOGS AND GTIDS":                                     false,
	} {
		if got := AllowedOnGalera(strings.Split(stmts, "|")); got != want {
			t.Errorf("%s: got %v", stmts, got)
		}
	}

	// A PXC node that is an async replica of an outside server, failing on a duplicate key: the skip is printed only.
	src := mysql("10.0.9.1", uA, uA+":1-100", "")
	n1 := mysql("10.0.1.1", uB, uA+":1-99", "")
	n2 := mysql("10.0.1.2", uC, uA+":1-99", "")
	n1.ClusterName, n2.ClusterName = "pxc", "pxc"
	n1.State.Galera, n2.State.Galera = true, true
	n2.State.ServerID = n1.State.ServerID
	c := channel("10.0.9.1")
	c.SQLRunning, c.SQLErrno, c.FailedGTID = "No", 1062, uA+":100"
	n1.State.Channels = []Channel{c}
	fs := analyze(t, []*Server{src, n1, n2}, Options{})
	f := find(fs, "sql-error")
	if f == nil || f.Fixes[0].Executable || !strings.Contains(f.Fixes[0].Why, "Galera") {
		t.Fatalf("skip on a PXC node: %+v", f)
	}
	// Starting the node's own channel is still allowed.
	n1.State.Channels[0] = channel("10.0.9.1")
	n1.State.Channels[0].SQLRunning = "No"
	if f := find(analyze(t, []*Server{src, n1, n2}, Options{}), "sql-stopped"); f == nil || !f.Fixes[0].Executable {
		t.Errorf("start on a PXC node: %+v", f)
	}

	// MariaDB Galera: gtid_strict_mode is set on every node by hand.
	m1, m2 := mariadb("10.0.3.1", 1, "0-1-10", ""), mariadb("10.0.3.2", 1, "0-1-10", "")
	m1.ClusterName, m2.ClusterName = "mg", "mg"
	m1.State.Galera, m2.State.Galera = true, true
	m1.State.Vars["gtid_strict_mode"], m2.State.Vars["gtid_strict_mode"] = "OFF", "OFF"
	for _, f := range analyze(t, []*Server{m1, m2}, Options{}) {
		if f.Code == "gtid-strict-mode" && (f.Fixes[0].Executable || !strings.Contains(f.Fixes[0].Title, "every node")) {
			t.Errorf("strict mode on Galera: %+v", f.Fixes[0])
		}
	}
}

// The errant inject, the skip and the replica-side mark all need --allow-inject-empty; starting a thread does not.
func TestInjectsEmpty(t *testing.T) {
	p := mysql("10.0.0.1", uA, uA+":1-100", "")
	r := mysql("10.0.0.2", uB, uA+":1-100,"+uB+":1-3", "", channel("10.0.0.1"))
	f := find(analyze(t, []*Server{p, r}, Options{}), "errant-transactions")
	if f == nil || !f.Fixes[0].Executable || !f.Fixes[0].Inject || !InjectsEmpty(f.Fixes[0]) {
		t.Fatalf("errant inject: %+v", f)
	}
	if !InjectsEmpty(Fix{Statements: []string{"SET GLOBAL sql_slave_skip_counter = 1"}}) ||
		InjectsEmpty(Fix{Statements: []string{"START REPLICA SQL_THREAD"}}) {
		t.Error("skip counter needs it, START REPLICA does not")
	}
}
