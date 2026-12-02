// Package gtidcheck reads the GTID and replication state of every server of a MySQL or MariaDB topology, finds
// what is wrong with it (settings, stopped or failing replicas, errant transactions, purged transactions a replica
// still needs) and builds the statements that fix it.
package gtidcheck

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Percona-Lab/pt-gtid-check/gtid"
	"github.com/Percona-Lab/pt-gtid-check/topology"
)

// Flavors.
const (
	MySQL   = "mysql"
	MariaDB = "mariadb"
)

// Worker is a row of performance_schema.replication_applier_status_by_worker (MySQL).
type Worker struct {
	ID       int    `json:"id"`
	Errno    int    `json:"errno,omitempty"`
	Error    string `json:"error,omitempty"`
	Applying string `json:"applying,omitempty"` // the transaction being applied, or the last one seen (5.7)
	Applied  string `json:"applied,omitempty"`  // the last transaction applied (8.0)
}

// Channel is a replication channel (MySQL) or connection (MariaDB) of a replica.
type Channel struct {
	Name         string        `json:"name"`
	Source       topology.Addr `json:"-"`
	SourceUUID   string        `json:"source_uuid,omitempty"`
	IORunning    string        `json:"io_running"`  // Yes, No, Connecting
	SQLRunning   string        `json:"sql_running"` // Yes, No
	IOErrno      int           `json:"io_errno,omitempty"`
	IOError      string        `json:"io_error,omitempty"`
	SQLErrno     int           `json:"sql_errno,omitempty"`
	SQLError     string        `json:"sql_error,omitempty"`
	Lag          int64         `json:"lag_seconds"` // -1 when NULL
	SQLState     string        `json:"sql_state,omitempty"`
	AutoPosition bool          `json:"auto_position,omitempty"` // MySQL SOURCE_AUTO_POSITION
	UsingGTID    string        `json:"using_gtid,omitempty"`    // MariaDB: No, Slave_Pos, Current_Pos
	Retrieved    gtid.Set      `json:"-"`                       // MySQL Retrieved_Gtid_Set
	IOPos        gtid.Pos      `json:"-"`                       // MariaDB Gtid_IO_Pos
	Filters      []string      `json:"filters,omitempty"`
	Workers      []Worker      `json:"workers,omitempty"`
	// FailedGTID is the transaction the SQL thread stopped on, when it can be found.
	FailedGTID string `json:"failed_gtid,omitempty"`
	// FailedGTIDs lists every distinct failing transaction (several workers can fail).
	FailedGTIDs []string `json:"-"`
}

// Label is the channel name for messages: "channel 'x'", or "the default channel".
func (c Channel) Label(flavor string) string {
	word := "channel"
	if flavor == MariaDB {
		word = "connection"
	}
	if c.Name == "" {
		return "the default " + word
	}
	return word + " '" + c.Name + "'"
}

// State is the GTID and replication state of a server.
type State struct {
	Flavor            string            `json:"flavor"`
	Version           string            `json:"version"`
	V                 [3]int            `json:"-"`
	ServerID          int64             `json:"server_id"`
	ServerUUID        string            `json:"server_uuid,omitempty"`
	Vars              map[string]string `json:"-"`
	Executed          gtid.Set          `json:"-"` // MySQL gtid_executed
	Purged            gtid.Set          `json:"-"` // MySQL gtid_purged
	BinlogPos         gtid.Pos          `json:"-"` // MariaDB gtid_binlog_pos
	BinlogState       []gtid.MariaDB    `json:"-"` // MariaDB gtid_binlog_state
	CurrentPos        gtid.Pos          `json:"-"` // MariaDB gtid_current_pos
	SlavePos          gtid.Pos          `json:"-"` // MariaDB gtid_slave_pos
	OldestBinlog      string            `json:"-"`
	OldestBinlogGTIDs gtid.Pos          `json:"-"` // MariaDB Gtid_list of the oldest binary log
	OldestBinlogKnown bool              `json:"-"`
	Channels          []Channel         `json:"channels,omitempty"`
	WorkersUnreadable bool              `json:"-"`
	Galera            bool              `json:"galera,omitempty"`
}

// Var returns a global variable (lower-case name), or "".
func (s State) Var(name string) string { return s.Vars[name] }

// On tells whether a boolean variable is ON (or 1).
func (s State) On(name string) bool {
	v := strings.ToUpper(s.Vars[name])
	return v == "ON" || v == "1" || v == "YES" || v == "TRUE"
}

// AtLeast tells whether the server version is at least major.minor.patch.
func (s State) AtLeast(major, minor, patch int) bool {
	v := s.V
	if v[0] != major {
		return v[0] > major
	}
	if v[1] != minor {
		return v[1] > minor
	}
	return v[2] >= patch
}

// GTIDMode is gtid_mode on MySQL; MariaDB always has GTIDs.
func (s State) GTIDMode() string {
	if s.Flavor == MariaDB {
		return "ON"
	}
	return strings.ToUpper(s.Var("gtid_mode"))
}

// LogReplicaUpdates is log_replica_updates (log_slave_updates before MySQL 8.0.26 and on MariaDB).
func (s State) LogReplicaUpdates() bool {
	if _, ok := s.Vars["log_replica_updates"]; ok {
		return s.On("log_replica_updates")
	}
	return s.On("log_slave_updates")
}

var stateVars = []string{"gtid_mode", "enforce_gtid_consistency", "gtid_executed", "gtid_purged", "log_bin",
	"log_replica_updates", "log_slave_updates", "binlog_format", "read_only", "super_read_only", "server_uuid",
	"server_id", "gtid_binlog_pos", "gtid_binlog_state", "gtid_current_pos", "gtid_slave_pos", "gtid_strict_mode",
	"gtid_domain_id", "replica_parallel_workers", "slave_parallel_workers", "slave_parallel_threads",
	"replica_preserve_commit_order", "slave_preserve_commit_order", "wsrep_on", "version", "version_comment"}

// ParseVersion reads major.minor.patch from a version string such as 8.0.45-36.1 or 10.11.6-MariaDB-log.
func ParseVersion(v string) [3]int {
	var out [3]int
	for i, p := range strings.SplitN(strings.SplitN(v, "-", 2)[0], ".", 3) {
		n, _ := strconv.Atoi(strings.TrimFunc(p, func(r rune) bool { return r < '0' || r > '9' }))
		out[i] = n
	}
	return out
}

// Collect reads the state of a server.
func Collect(ctx context.Context, db topology.Queryer) (State, error) {
	st := State{Vars: map[string]string{}}
	in := "'" + strings.Join(stateVars, "','") + "'"
	rows, err := topology.QueryMaps(ctx, db, "SHOW GLOBAL VARIABLES WHERE Variable_name IN ("+in+")")
	if err != nil {
		return st, fmt.Errorf("read the global variables: %w", err)
	}
	for _, r := range rows {
		st.Vars[strings.ToLower(r["variable_name"])] = r["value"]
	}
	st.Version = st.Var("version")
	st.V = ParseVersion(st.Version)
	st.Flavor = MySQL
	if strings.Contains(strings.ToLower(st.Version+" "+st.Var("version_comment")), "mariadb") {
		st.Flavor = MariaDB
	}
	st.ServerID, _ = strconv.ParseInt(st.Var("server_id"), 10, 64)
	st.ServerUUID = strings.ToLower(st.Var("server_uuid"))
	st.Galera = st.On("wsrep_on")

	if st.Flavor == MySQL {
		if st.Executed, err = gtid.ParseSet(st.Var("gtid_executed")); err != nil {
			return st, err
		}
		if st.Purged, err = gtid.ParseSet(st.Var("gtid_purged")); err != nil {
			return st, err
		}
	} else {
		for name, p := range map[string]*gtid.Pos{"gtid_binlog_pos": &st.BinlogPos, "gtid_current_pos": &st.CurrentPos,
			"gtid_slave_pos": &st.SlavePos} {
			if *p, err = gtid.ParsePos(st.Var(name)); err != nil {
				return st, fmt.Errorf("%s: %w", name, err)
			}
		}
		if st.BinlogState, err = gtid.ParseList(st.Var("gtid_binlog_state")); err != nil {
			return st, fmt.Errorf("gtid_binlog_state: %w", err)
		}
		st.readOldestBinlog(ctx, db)
	}
	if err := st.readChannels(ctx, db); err != nil {
		return st, err
	}
	return st, nil
}

// readOldestBinlog reads the Gtid_list event of the oldest binary log (MariaDB): the GTIDs written before it,
// which the server can no longer send. It needs the BINLOG MONITOR (or REPLICATION SLAVE) privilege.
func (st *State) readOldestBinlog(ctx context.Context, db topology.Queryer) {
	if !st.On("log_bin") {
		return
	}
	logs, err := topology.QueryMaps(ctx, db, "SHOW BINARY LOGS")
	if err != nil || len(logs) == 0 {
		return
	}
	st.OldestBinlog = logs[0]["log_name"]
	events, err := topology.QueryMaps(ctx, db, "SHOW BINLOG EVENTS IN "+quoteString(st.OldestBinlog)+" LIMIT 5")
	if err != nil {
		return
	}
	for _, e := range events {
		if strings.EqualFold(e["event_type"], "Gtid_list") {
			info := strings.Trim(strings.TrimSpace(e["info"]), "[]")
			if p, err := gtid.ParsePos(info); err == nil {
				st.OldestBinlogGTIDs, st.OldestBinlogKnown = p, true
			}
			return
		}
	}
}

var (
	reMySQLFailed = regexp.MustCompile(`transaction '([^']+)'`)
	reMariaGTID   = regexp.MustCompile(`\bGtid (\d+-\d+-\d+)`)
)

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func (st *State) readChannels(ctx context.Context, db topology.Queryer) error {
	var rows []map[string]string
	var err error
	queries := []string{"SHOW REPLICA STATUS", "SHOW SLAVE STATUS"}
	if st.Flavor == MariaDB {
		queries = []string{"SHOW ALL SLAVES STATUS", "SHOW SLAVE STATUS"}
	}
	for _, q := range queries {
		if rows, err = topology.QueryMaps(ctx, db, q); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("read the replication status (needs REPLICATION CLIENT): %w", err)
	}
	f := topology.First
	for _, r := range rows {
		host := f(r["source_host"], r["master_host"])
		if host == "" {
			continue // RESET REPLICA left an empty channel
		}
		c := Channel{
			Name:       f(r["channel_name"], r["connection_name"]),
			Source:     topology.Addr{Host: host, Port: atoi(f(r["source_port"], r["master_port"]))},
			SourceUUID: strings.ToLower(f(r["source_uuid"], r["master_uuid"])),
			IORunning:  f(r["replica_io_running"], r["slave_io_running"]),
			SQLRunning: f(r["replica_sql_running"], r["slave_sql_running"]),
			IOErrno:    atoi(r["last_io_errno"]),
			IOError:    r["last_io_error"],
			SQLErrno:   atoi(r["last_sql_errno"]),
			SQLError:   r["last_sql_error"],
			Lag:        -1,
			SQLState:   f(r["replica_sql_running_state"], r["slave_sql_running_state"]),
			UsingGTID:  r["using_gtid"],
		}
		if lag := f(r["seconds_behind_source"], r["seconds_behind_master"]); lag != "" {
			c.Lag, _ = strconv.ParseInt(lag, 10, 64)
		}
		c.AutoPosition = r["auto_position"] == "1"
		for _, k := range []string{"replicate_do_db", "replicate_ignore_db", "replicate_do_table", "replicate_ignore_table",
			"replicate_wild_do_table", "replicate_wild_ignore_table", "replicate_rewrite_db"} {
			if v := strings.TrimSpace(r[k]); v != "" {
				c.Filters = append(c.Filters, k+"="+v)
			}
		}
		if st.Flavor == MySQL {
			if c.Retrieved, err = gtid.ParseSet(r["retrieved_gtid_set"]); err != nil {
				return err
			}
		} else {
			if c.IOPos, err = gtid.ParsePos(r["gtid_io_pos"]); err != nil {
				return err
			}
			if m := reMariaGTID.FindStringSubmatch(c.SQLError); m != nil {
				c.FailedGTID = m[1]
				c.FailedGTIDs = []string{m[1]}
			}
		}
		st.Channels = append(st.Channels, c)
	}
	if st.Flavor == MySQL && len(st.Channels) > 0 {
		st.readWorkers(ctx, db)
	}
	return nil
}

// readWorkers reads the applier workers and finds the transactions the SQL thread stopped on.
func (st *State) readWorkers(ctx context.Context, db topology.Queryer) {
	rows, err := topology.QueryMaps(ctx, db, "SELECT * FROM performance_schema.replication_applier_status_by_worker")
	if err != nil {
		st.WorkersUnreadable = true
	}
	for i := range st.Channels {
		c := &st.Channels[i]
		seen := map[string]bool{}
		add := func(g string) {
			if g = strings.TrimSpace(g); g != "" && g != "ANONYMOUS" && !seen[g] {
				seen[g] = true
				c.FailedGTIDs = append(c.FailedGTIDs, g)
			}
		}
		for _, r := range rows {
			if r["channel_name"] != c.Name {
				continue
			}
			w := Worker{ID: atoi(r["worker_id"]), Errno: atoi(r["last_error_number"]), Error: r["last_error_message"],
				Applying: topology.First(r["applying_transaction"], r["last_seen_transaction"]), Applied: r["last_applied_transaction"]}
			c.Workers = append(c.Workers, w)
			if w.Errno != 0 {
				if m := reMySQLFailed.FindStringSubmatch(w.Error); m != nil {
					add(m[1])
				} else {
					add(w.Applying)
				}
			}
		}
		if c.SQLErrno != 0 && len(c.FailedGTIDs) == 0 {
			if m := reMySQLFailed.FindStringSubmatch(c.SQLError); m != nil {
				add(m[1])
			}
		}
		if len(c.FailedGTIDs) == 1 {
			c.FailedGTID = c.FailedGTIDs[0]
		}
	}
}

// quoteString quotes a string literal for MySQL.
func quoteString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	return "'" + r.Replace(s) + "'"
}
