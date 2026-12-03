package gtidcheck

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Percona-Lab/pt-gtid-check/gtid"
	"github.com/Percona-Lab/pt-gtid-check/topology"
)

// Severity of a finding.
type Severity int

const (
	Info Severity = iota
	Warning
	Critical
)

func (s Severity) String() string {
	return [...]string{"INFO", "WARNING", "CRITICAL"}[s]
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(strings.ToLower(s.String())) }

// Server is a server and its state.
type Server struct {
	topology.Member
	State State
	Err   error // the state could not be read
	// External servers are sources outside the topology (upstream of the server checked, or another source of a
	// multi-source replica). They are read to compare with, not checked.
	External bool
}

// Fix is a way to fix a finding: statements to run on one server.
type Fix struct {
	Title      string        `json:"title"`
	Target     topology.Node `json:"-"`
	Server     string        `json:"server,omitempty"`
	Statements []string      `json:"statements,omitempty"`
	// Executable fixes are run by --execute. The others are printed for a person to run, or are steps outside
	// SQL (a configuration change, a rebuild); Why says why.
	Executable bool `json:"executable"`
	// Inject fixes commit empty transactions (SET GTID_NEXT), or skip a transaction (MariaDB sql_slave_skip_counter);
	// --execute runs them only with --allow-inject-empty. Analyze sets it on every fix with SET GTID_NEXT.
	Inject bool     `json:"injects_empty_transactions,omitempty"`
	Why    string   `json:"not_executable_because,omitempty"`
	Notes  []string `json:"notes,omitempty"`
}

// Finding is a problem (or a note) about a server.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Server   string   `json:"server"`
	Channel  string   `json:"channel,omitempty"`
	Title    string   `json:"title"`
	Details  []string `json:"details,omitempty"`
	Explain  string   `json:"explanation,omitempty"`
	Fixes    []Fix    `json:"fixes,omitempty"`
}

// Options tune the analysis.
type Options struct {
	MaxLag    int64  // seconds of lag that make a warning; 0 disables the check
	MaxInject uint64 // most empty transactions an executable fix injects
	// Refresh reads a server's state again. Errant transactions are confirmed with fresh reads of the sources,
	// read after the replica: a transaction committed on the source after the source was read could otherwise
	// look errant on the replica.
	Refresh func(*Server) (State, error)
	Retries int
	Wait    time.Duration
	Matcher *topology.Matcher
}

type analyzer struct {
	o        Options
	servers  []*Server
	findings []Finding
	// purgedGap[server label + channel] holds the transactions the channel's source purged that the replica
	// does not have (MySQL), or the domains it is behind in (MariaDB).
	purgedGap map[string]string
	errant    map[*Server]bool
}

// Analyze checks the servers and returns the findings, the most severe first. topo supplies the servers that
// could not be reached and the replicas that could not be identified.
func Analyze(servers []*Server, topo topology.Topology, o Options) []Finding {
	if o.Matcher == nil {
		panic("gtidcheck.Analyze: Options.Matcher is required")
	}
	a := &analyzer{o: o, servers: servers, purgedGap: map[string]string{}, errant: map[*Server]bool{}}
	for _, f := range topo.Required() {
		a.add(Finding{Severity: Critical, Code: "unreachable", Server: f.Label(),
			Title:   "Could not connect; this server was not checked",
			Details: []string{fmt.Sprintf("found as %s: %v", f.Reason, f.Err)}})
	}
	for _, g := range topo.Gaps {
		a.add(Finding{Severity: Warning, Code: "replica-not-found", Server: strings.SplitN(g, " has ", 2)[0],
			Title:   "A connected replica could not be identified, so it was not checked",
			Details: []string{g},
			Explain: "Name it with --replicas or in --inventory, or set report_host and report_port on it so it shows in SHOW REPLICAS. Binary log readers such as Debezium also show up as replicas."})
	}
	for _, s := range servers {
		if s.Err != nil && !s.External {
			a.add(Finding{Severity: Critical, Code: "unreadable", Server: s.Label(), Title: "Could not read the replication state",
				Details: []string{s.Err.Error()}})
		}
	}
	a.duplicates()
	for _, s := range a.checked() {
		a.purged(s)
	}
	for _, s := range a.checked() {
		a.errantTransactions(s)
	}
	for _, s := range a.checked() {
		a.settings(s)
		a.channels(s)
	}
	a.guardGalera()
	a.markInject()
	sort.SliceStable(a.findings, func(i, j int) bool { return a.findings[i].Severity > a.findings[j].Severity })
	return a.findings
}

func (a *analyzer) add(f Finding) {
	f.ID = f.Code + "|" + f.Server + "|" + f.Channel
	for i := range f.Fixes {
		if f.Fixes[i].Server == "" {
			f.Fixes[i].Server = f.Fixes[i].Target.Label()
		}
	}
	a.findings = append(a.findings, f)
}

// checked returns the servers of the topology whose state was read.
func (a *analyzer) checked() []*Server {
	var out []*Server
	for _, s := range a.servers {
		if !s.External && s.Err == nil {
			out = append(out, s)
		}
	}
	return out
}

// sourceOf returns the server a channel replicates from, or nil.
func (a *analyzer) sourceOf(c Channel) *Server {
	for _, t := range a.servers {
		if a.o.Matcher.SameServer(c.Source, t.Member) {
			return t
		}
	}
	return nil
}

// galera tells whether s is a Galera/PXC node.
func (a *analyzer) galera(s *Server) bool {
	return s.State.Galera || len(a.peers(s)) > 0
}

const galeraSkipWhy = "a Galera/PXC node: an empty GTID transaction may not replicate through the cluster, leaving the nodes with different GTID sets; skip it by hand only after checking that on your version"

// AllowedOnGalera tells whether --execute may run these statements on a Galera/PXC node: only starting and stopping
// the node's own async replication, and switching it to auto-positioning. Nothing that writes or changes a setting.
func AllowedOnGalera(statements []string) bool {
	for _, st := range statements {
		u := strings.ToUpper(strings.Join(strings.Fields(st), " "))
		switch {
		case strings.HasPrefix(u, "--"),
			strings.HasPrefix(u, "START REPLICA"), strings.HasPrefix(u, "START SLAVE"),
			strings.HasPrefix(u, "STOP REPLICA"), strings.HasPrefix(u, "STOP SLAVE"),
			strings.HasPrefix(u, "CHANGE REPLICATION SOURCE TO SOURCE_AUTO_POSITION = 1"),
			strings.HasPrefix(u, "CHANGE MASTER TO MASTER_AUTO_POSITION = 1"),
			strings.HasPrefix(u, "CHANGE MASTER") && strings.HasSuffix(u, "TO MASTER_USE_GTID = SLAVE_POS"):
		default:
			return false
		}
	}
	return len(statements) > 0
}

// InjectsEmpty tells whether a fix commits empty transactions (SET GTID_NEXT) or skips a transaction, so that
// --execute runs it only with --allow-inject-empty. It reads the statements, so no fix can leave it out.
func InjectsEmpty(x Fix) bool {
	if x.Inject {
		return true
	}
	for _, s := range x.Statements {
		u := strings.ToUpper(s)
		if strings.Contains(u, "GTID_NEXT") || strings.Contains(u, "SKIP_COUNTER") {
			return true
		}
	}
	return false
}

// markInject sets Inject on every fix that injects empty transactions or skips one.
func (a *analyzer) markInject() {
	for i := range a.findings {
		for j := range a.findings[i].Fixes {
			x := &a.findings[i].Fixes[j]
			x.Inject = InjectsEmpty(*x)
		}
	}
}

// guardGalera makes sure no fix that --execute runs on a Galera/PXC node does more than AllowedOnGalera permits, even
// if a check forgets it.
func (a *analyzer) guardGalera() {
	for i := range a.findings {
		for j := range a.findings[i].Fixes {
			x := &a.findings[i].Fixes[j]
			if !x.Executable || AllowedOnGalera(x.Statements) {
				continue
			}
			for _, s := range a.servers {
				if a.galera(s) && strings.EqualFold(s.Node.Addr.String(), x.Target.Addr.String()) {
					x.Executable = false
					if x.Why == "" {
						x.Why = "a Galera/PXC node: pt-gtid-check only starts, stops and auto-positions replication there"
					}
					break
				}
			}
		}
	}
}

// peers returns the other members of s's Galera cluster.
func (a *analyzer) peers(s *Server) []*Server {
	var out []*Server
	if s.ClusterName == "" {
		return nil
	}
	for _, t := range a.servers {
		if t != s && t.ClusterName == s.ClusterName && !t.External {
			out = append(out, t)
		}
	}
	return out
}

// inAsync tells whether s replicates asynchronously: it has a channel, or a server has a channel from it.
func (a *analyzer) inAsync(s *Server) bool {
	return len(s.State.Channels) > 0 || len(a.replicasOf(s)) > 0
}

// replicasOf returns the servers with a channel from s.
func (a *analyzer) replicasOf(s *Server) []*Server {
	var out []*Server
	for _, t := range a.servers {
		if t == s || t.Err != nil {
			continue
		}
		for _, c := range t.State.Channels {
			if a.sourceOf(c) == s {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// root follows the replication sources up from s to the top of the topology (or around a circle).
func (a *analyzer) root(s *Server) *Server {
	seen := map[*Server]bool{s: true}
	cur := s
	for {
		var next *Server
		for _, c := range cur.State.Channels {
			if t := a.sourceOf(c); t != nil && t.Err == nil {
				next = t
				break
			}
		}
		if next == nil || seen[next] {
			return cur
		}
		seen[next] = true
		cur = next
	}
}

// inCircle tells whether s replicates, through its channels, from a server that replicates from s.
func (a *analyzer) inCircle(s *Server) bool {
	seen := map[*Server]bool{}
	var walk func(t *Server) bool
	walk = func(t *Server) bool {
		for _, c := range t.State.Channels {
			u := a.sourceOf(c)
			if u == nil {
				continue
			}
			if u == s {
				return true
			}
			if !seen[u] {
				seen[u] = true
				if walk(u) {
					return true
				}
			}
		}
		return false
	}
	return walk(s)
}

func plural(n uint64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// duplicates finds servers that share a server_uuid or a server_id.
func (a *analyzer) duplicates() {
	byUUID := map[string][]*Server{}
	byID := map[int64][]*Server{}
	var uuids []string
	var ids []int64
	for _, s := range a.servers {
		if s.Err != nil {
			continue
		}
		if u := s.State.ServerUUID; u != "" {
			if byUUID[u] == nil {
				uuids = append(uuids, u)
			}
			byUUID[u] = append(byUUID[u], s)
		}
		if byID[s.State.ServerID] == nil {
			ids = append(ids, s.State.ServerID)
		}
		byID[s.State.ServerID] = append(byID[s.State.ServerID], s)
	}
	names := func(ss []*Server) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.Label())
		}
		return strings.Join(out, ", ")
	}
	for _, u := range uuids {
		ss := byUUID[u]
		if len(ss) < 2 {
			continue
		}
		a.add(Finding{Severity: Critical, Code: "duplicate-server-uuid", Server: names(ss),
			Title:   "Servers share server_uuid " + u,
			Explain: "Each server stamps its own transactions with its server_uuid, so these servers' GTIDs collide, and a replica refuses a source with its own UUID. This happens when a server is cloned by copying its data directory, auto.cnf included.",
			Fixes: []Fix{{Title: "Give each copy a new server_uuid", Server: names(ss[1:]),
				Why:   "needs a restart",
				Notes: []string{"On each server but one: stop mysqld, delete auto.cnf from the data directory, and start mysqld; it creates a new UUID.", "Then run pt-gtid-check again: transactions already written under the shared UUID may need to be checked for errant transactions."}}}})
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	maxID := int64(0)
	for _, id := range ids {
		if id > maxID {
			maxID = id
		}
	}
	for _, id := range ids {
		ss := byID[id]
		if len(ss) < 2 {
			continue
		}
		cluster := ss[0].ClusterName
		sameCluster, allAurora := cluster != "", true
		for _, s := range ss {
			sameCluster = sameCluster && s.ClusterName == cluster
			allAurora = allAurora && s.Aurora
		}
		if sameCluster || allAurora {
			continue // Galera peers may share a server_id; Aurora instances do not replicate by binary log
		}
		var steps []string
		for _, s := range ss[1:] {
			maxID++
			steps = append(steps, fmt.Sprintf("%s: SET GLOBAL server_id = %d, and server_id = %d in my.cnf; then restart replication (STOP/START REPLICA)", s.Label(), maxID, maxID))
		}
		a.add(Finding{Severity: Critical, Code: "duplicate-server-id", Server: names(ss),
			Title:   fmt.Sprintf("Servers share server_id %d", id),
			Explain: "Replication uses server_id to skip a server's own events: a replica ignores, or disconnects from, events that carry its own server_id.",
			Fixes:   []Fix{{Title: "Give each server its own server_id", Server: names(ss[1:]), Why: "choose the new IDs yourself", Notes: steps}}})
	}
}

// settings checks a server's GTID and binary log settings.
func (a *analyzer) settings(s *Server) {
	st := s.State
	label := s.Label()
	auroraReader := s.Aurora && !s.Primary && len(st.Channels) == 0 // shares the writer's storage
	// GTIDs matter only for asynchronous replication: Galera replicates between its nodes without them. A server
	// in async replication needs them; a Galera peer of one needs them to take over its replicas or its source.
	sev, why := Info, "GTIDs are only needed if you add asynchronous replicas or sources: nothing replicates asynchronously to or from this server now."
	peerInAsync := false
	for _, p := range a.peers(s) {
		peerInAsync = peerInAsync || a.inAsync(p)
	}
	switch {
	case a.inAsync(s):
		sev, why = Critical, "This server is in asynchronous replication"
	case peerInAsync:
		sev, why = Warning, "A node of this cluster is in asynchronous replication; without GTIDs here, its replicas or its source cannot move to this node"
	}
	if st.Flavor == MySQL {
		if mode := st.GTIDMode(); mode != "ON" && !auroraReader {
			explain := "GTID replication needs gtid_mode=ON and enforce_gtid_consistency=ON on every server. "
			if sev == Info {
				explain = ""
			} else {
				why += "."
			}
			explain += why
			fix := Fix{Title: "Turn on GTIDs online, one step at a time on every server", Target: s.Node,
				Why: "each step must be done on every server of the topology before the next",
				Statements: []string{
					"SET PERSIST enforce_gtid_consistency = WARN  -- then watch the error log for statements that GTIDs do not allow",
					"SET PERSIST enforce_gtid_consistency = ON",
					"SET PERSIST gtid_mode = OFF_PERMISSIVE",
					"SET PERSIST gtid_mode = ON_PERMISSIVE",
					"-- wait until SHOW STATUS LIKE 'Ongoing_anonymous_transaction_count' is 0 on every server",
					"SET PERSIST gtid_mode = ON",
				},
				Notes: []string{"MySQL 5.7 has no SET PERSIST: use SET GLOBAL and add the settings to my.cnf.", "Then turn on auto-positioning on the replicas."}}
			if st.Galera {
				fix.Title = "Turn on GTIDs online, one step at a time on every node of the cluster"
				fix.Why = "each step must be done on every node of the cluster before the next: the nodes must have the same gtid_mode"
			}
			title := fmt.Sprintf("gtid_mode is %s (enforce_gtid_consistency %s)", mode, strings.ToUpper(st.Var("enforce_gtid_consistency")))
			if sev == Info {
				title += ": fine without asynchronous replication"
			}
			fixes := []Fix{fix}
			if sev == Info {
				fixes = nil // nothing to fix now
				explain += " To add asynchronous replication later, turn GTIDs on first, in stages on every node: https://dev.mysql.com/doc/refman/8.0/en/replication-mode-change-online-enable-gtids.html"
			}
			a.add(Finding{Severity: sev, Code: "gtid-mode", Server: label, Title: title, Explain: explain, Fixes: fixes})
		}
	} else if !st.On("gtid_strict_mode") {
		f := Fix{Title: "Turn on gtid_strict_mode", Target: s.Node, Statements: []string{"SET GLOBAL gtid_strict_mode = ON"},
			Executable: true, Notes: []string{"Also add gtid_strict_mode = ON to my.cnf, or it is off again after a restart."}}
		if a.errant[s] {
			f.Executable, f.Why = false, "the server has errant transactions: fix them first, or replication stops on them"
		} else if a.galera(s) {
			f.Title = "Turn on gtid_strict_mode on every node of the cluster"
			f.Executable, f.Why = false, "a Galera node: set it on every node of the cluster, not on one"
		}
		if sev == Critical {
			sev = Warning // strict mode guards the GTID position; replication still works without it
		}
		a.add(Finding{Severity: sev, Code: "gtid-strict-mode", Server: label, Title: "gtid_strict_mode is OFF",
			Explain: "Without strict mode MariaDB accepts out-of-order GTIDs and writes to a replica in the replicated domain, which makes the replica's GTID position wrong after a failover.",
			Fixes:   []Fix{f}})
	}

	if s.Aurora {
		return // Aurora readers share the writer's storage; they need no binary log
	}
	isReplica := len(st.Channels) > 0
	hasReplicas := len(a.replicasOf(s)) > 0
	restart := func(name string) Fix {
		return Fix{Title: "Set " + name + " = ON in my.cnf and restart", Target: s.Node, Why: "needs a restart",
			Notes: []string{"[mysqld]\n" + name + " = ON"}}
	}
	updates := "log_replica_updates"
	if st.Flavor == MariaDB || !st.AtLeast(8, 0, 26) {
		updates = "log_slave_updates"
	}
	switch {
	case !st.On("log_bin") && (isReplica || len(a.peers(s)) > 0):
		a.add(Finding{Severity: Warning, Code: "no-binlog", Server: label, Title: "The binary log is off",
			Explain: "This server cannot be promoted to source, or serve replicas, without it.",
			Fixes:   []Fix{restart("log_bin")}})
	case st.On("log_bin") && !st.LogReplicaUpdates() && st.Galera && hasReplicas:
		a.add(Finding{Severity: Critical, Code: "log-replica-updates", Server: label,
			Title:   updates + " is OFF on a Galera node with replicas",
			Explain: "Writes made on the other cluster nodes are not written to this node's binary log, so its replicas miss them.",
			Fixes:   []Fix{restart(updates)}})
	case st.On("log_bin") && !st.LogReplicaUpdates() && isReplica:
		a.add(Finding{Severity: Warning, Code: "log-replica-updates", Server: label, Title: updates + " is OFF",
			Explain: "The transactions this replica applies are not in its binary log. If it is promoted, the other replicas cannot get those transactions from it.",
			Fixes:   []Fix{restart(updates)}})
	}

	if st.Flavor == MariaDB && len(st.Channels) > 1 {
		domains := map[string][]string{}
		for _, c := range st.Channels {
			if t := a.sourceOf(c); t != nil && t.Err == nil {
				d := t.State.Var("gtid_domain_id")
				domains[d] = append(domains[d], t.Label())
			}
		}
		for d, srcs := range domains {
			if len(srcs) > 1 {
				a.add(Finding{Severity: Warning, Code: "shared-domain", Server: label,
					Title:   fmt.Sprintf("Sources %s share gtid_domain_id %s", strings.Join(srcs, ", "), d),
					Explain: "Each source of a multi-source replica needs its own gtid_domain_id, or their GTIDs mix in one domain and the replica's position is wrong.",
					Fixes:   []Fix{{Title: "Give each source its own gtid_domain_id", Why: "choose the domain IDs yourself", Server: strings.Join(srcs[1:], ", "), Notes: []string{"SET GLOBAL gtid_domain_id = N, and in my.cnf"}}}})
			}
		}
	}
}

// purged finds, for each channel, transactions the source purged that the replica does not have.
func (a *analyzer) purged(s *Server) {
	st := s.State
	for _, c := range st.Channels {
		t := a.sourceOf(c)
		if t == nil || t.Err != nil || t.State.Flavor != st.Flavor {
			continue
		}
		key := s.Label() + "|" + c.Name
		var gap string
		var count uint64
		if st.Flavor == MySQL {
			missing := t.State.Purged.Subtract(st.Executed.Union(c.Retrieved))
			if missing.Empty() {
				continue
			}
			gap, count = missing.String(), missing.Count()
			a.purgedGap[key] = gap
			if !c.AutoPosition {
				continue // it only matters with auto-positioning; see the auto-position check
			}
		} else {
			if !t.State.OldestBinlogKnown || strings.EqualFold(c.UsingGTID, "No") {
				continue
			}
			pos := st.SlavePos
			if strings.EqualFold(c.UsingGTID, "Current_Pos") {
				pos = st.CurrentPos
			}
			merged := gtid.Pos{}
			for d, g := range pos {
				merged[d] = g
			}
			for d, g := range c.IOPos {
				if old, ok := merged[d]; !ok || g.Seq > old.Seq {
					merged[d] = g
				}
			}
			behind := merged.Behind(t.State.OldestBinlogGTIDs)
			if len(behind) == 0 {
				continue
			}
			var parts []string
			for _, g := range behind {
				parts = append(parts, fmt.Sprintf("domain %d (the source's oldest binary log %s starts after %s; the replica is at %s)",
					g.Domain, t.State.OldestBinlog, g, posOrNone(merged, g.Domain)))
			}
			gap, count = strings.Join(parts, "; "), uint64(len(behind))
			a.purgedGap[key] = gap
		}
		sev, when := Critical, "It cannot connect to this source"
		if c.IORunning == "Yes" {
			sev, when = Warning, "It is connected now, but cannot reconnect to this source after a restart or a network error"
		}
		what := fmt.Sprintf("%d %s", count, plural(count, "transaction", "transactions"))
		if st.Flavor == MariaDB {
			what = fmt.Sprintf("%d %s", count, plural(count, "domain", "domains"))
		}
		f := Finding{Severity: sev, Code: "purged-transactions", Server: s.Label(), Channel: c.Name,
			Title:   fmt.Sprintf("Source %s has purged %s this replica still needs", t.Label(), what),
			Details: []string{"missing: " + gap},
			Explain: when + ": the source no longer has those transactions in its binary logs.",
			Fixes: []Fix{{Title: "Rebuild the replica from a backup or a clone of a current server", Target: s.Node,
				Why:   "no statement brings back purged transactions",
				Notes: []string{"MySQL 8.0.17+: the clone plugin (CLONE INSTANCE FROM ...), or Percona XtraBackup."}}}}
		if st.Flavor == MySQL {
			fix := Fix{Title: "Only if the replica already has the data of those transactions: record them as done", Target: s.Node,
				Statements: []string{"SET GLOBAL gtid_purged = " + quoteString("+"+gap)}, Why: "only you can tell that the data is already there",
				Notes: []string{"Typical after restoring a backup without setting gtid_purged. If the data is not there, the replica silently differs from the source."}}
			if !st.AtLeast(8, 0, 0) {
				fix.Statements = purgedStatements57(st, gap)
				fix.Why = "only you can tell that the data is already there; RESET MASTER deletes this server's binary logs"
				fix.Notes = append(fix.Notes, "MySQL 5.7 cannot add to gtid_purged, so this resets it to what the server has executed plus the missing transactions. Run the statements in one session: @gtids holds the set.",
					"RESET MASTER deletes this server's binary logs: its own replicas, and backups or tools that read them, lose them.")
			}
			f.Fixes = append(f.Fixes, fix)
		}
		a.add(f)
	}
}

// purgedStatements57 records gap as done on MySQL 5.7, which only sets gtid_purged when gtid_executed is empty. It reads
// gtid_executed after the replica threads stop, so a transaction applied since the check is kept.
func purgedStatements57(st State, gap string) []string {
	return []string{
		stopStatement(st, "", Channel{}),
		"SET @gtids = CONCAT_WS(',', NULLIF(@@GLOBAL.gtid_executed, ''), " + quoteString(gap) + ")",
		resetBinlogsStatement(st),
		"SET GLOBAL gtid_purged = @gtids",
		startStatement(st, "", Channel{}),
	}
}

func posOrNone(p gtid.Pos, d uint32) string {
	if g, ok := p[d]; ok {
		return g.String()
	}
	return "nothing in that domain"
}

// errantTransactions finds transactions on s that none of its upstream servers (sources and Galera peers) has.
func (a *analyzer) errantTransactions(s *Server) {
	st := s.State
	var ups []*Server
	for _, c := range st.Channels {
		t := a.sourceOf(c)
		if t == nil || t.Err != nil {
			a.add(Finding{Severity: Warning, Code: "errant-unchecked", Server: s.Label(), Channel: c.Name,
				Title: fmt.Sprintf("Could not check for errant transactions: source %s was not read", c.Source)})
			return
		}
		ups = append(ups, t)
	}
	ups = append(ups, a.peers(s)...)
	if len(ups) == 0 {
		return
	}
	if st.Flavor == MySQL {
		a.errantMySQL(s, ups)
	} else {
		a.errantMariaDB(s, ups)
	}
}

func (a *analyzer) refresh(ups []*Server) {
	if a.o.Refresh == nil {
		return
	}
	time.Sleep(a.o.Wait)
	for _, u := range ups {
		if st, err := a.o.Refresh(u); err == nil {
			u.State = st
		}
	}
}

func (a *analyzer) errantMySQL(s *Server, ups []*Server) {
	st := s.State
	if st.GTIDMode() != "ON" {
		return
	}
	compute := func(base gtid.Set) gtid.Set {
		union := gtid.Set{}
		for _, u := range ups {
			union = union.Union(u.State.Executed)
		}
		return base.Subtract(union)
	}
	errant := compute(st.Executed)
	circle := a.inCircle(s)
	if circle {
		errant = errant.Without(st.ServerUUID) // its own writes, on their way around the circle
	}
	for i := 0; i < a.o.Retries && !errant.Empty(); i++ {
		a.refresh(ups)
		errant = compute(errant)
	}
	if errant.Empty() {
		return
	}
	a.errant[s] = true
	n := errant.Count()
	var upNames []string
	for _, u := range ups {
		upNames = append(upNames, u.Label())
	}
	f := Finding{Severity: Critical, Code: "errant-transactions", Server: s.Label(),
		Title:   fmt.Sprintf("%d errant %s: on this server but not on %s", n, plural(n, "transaction", "transactions"), strings.Join(upNames, ", ")),
		Details: []string{"errant: " + errant.String()},
		Explain: "These transactions were written on this server directly. If it is promoted, the other replicas fetch and apply them; once they are purged from its binary logs, the other replicas cannot connect to it at all.",
	}
	if own := errant.Without(st.ServerUUID); own.Empty() {
		f.Details = append(f.Details, "they carry this server's own server_uuid: written by a client connected to it (is read_only / super_read_only ON?)")
	}

	// Fix 1: inject empty transactions at the top of the topology, from where they replicate everywhere.
	root := a.root(s)
	if root == s && len(ups) > 0 {
		root = ups[0]
	}
	inject := Fix{Title: "Inject empty transactions with these GTIDs at the top of the topology, from where they replicate to every server",
		Target: root.Node, Executable: true,
		Notes: []string{"The errant transactions' data changes stay only on " + s.Label() + ": compare the data with pt-table-checksum, and repair it with pt-table-sync if needed."}}
	gtids, all := errant.GTIDs(a.o.MaxInject)
	switch {
	case !all:
		inject.Executable = false
		inject.Why = fmt.Sprintf("%d transactions is more than --max-inject %d", n, a.o.MaxInject)
		sample := emptyTransactions(gtids[:min(len(gtids), 2)])
		inject.Statements = append(sample[:len(sample)-1], "-- ... the same for each GTID of "+errant.String(), "SET GTID_NEXT = 'AUTOMATIC'")
	default:
		inject.Statements = emptyTransactions(gtids)
	}
	switch {
	case root.State.Galera || len(a.peers(root)) > 0:
		inject.Executable, inject.Why = false, "the target is a Galera/PXC node: check on a test cluster that your version replicates empty GTID transactions to every node first"
		if a.galera(s) {
			inject.Why += ", or fix it on the async replicas instead (see errant-upstream)"
		}
	case root.State.GTIDMode() != "ON":
		inject.Executable, inject.Why = false, "gtid_mode is not ON on "+root.Label()
	case root.State.On("super_read_only") || root.State.On("read_only"):
		inject.Executable, inject.Why = false, root.Label()+" is read-only"
	case root.External:
		inject.Notes = append(inject.Notes, root.Label()+" is upstream of the server you named; it was not checked itself.")
	}
	f.Fixes = append(f.Fixes, inject)

	// Fix 2: remove them from the errant server's own GTID history.
	keep := st.Executed.Subtract(errant)
	remove := Fix{Title: "Or remove them from this server's GTID history", Target: s.Node,
		Why: "deletes all of " + s.Label() + "'s binary logs",
		Statements: []string{stopStatement(st, "", Channel{}), resetBinlogsStatement(st),
			"SET GLOBAL gtid_purged = " + quoteString(keep.String()), startStatement(st, "", Channel{})},
		Notes: []string{"Only for a replica whose own replicas (if any) already have every transaction: its binary logs are deleted.", "The data changes stay on this server, as with the first fix."}}
	if len(a.replicasOf(s)) > 0 {
		remove.Notes = append(remove.Notes, "This server has replicas of its own: they keep the errant transactions; fix them the same way.")
	}
	if st.Galera || len(a.peers(s)) > 0 {
		remove.Why = "deletes all of " + s.Label() + "'s binary logs, on a cluster node"
	}
	f.Fixes = append(f.Fixes, remove)

	// On a Galera node: the async replicas of the cluster can mark them as done themselves, without touching the cluster.
	if st.Galera || len(a.peers(s)) > 0 {
		if n := a.errantOnReplicas(s, errant); n > 0 {
			f.Fixes = append(f.Fixes, Fix{Title: fmt.Sprintf("Or, without touching the cluster: mark them as done on its %d async %s", n, plural(uint64(n), "replica", "replicas")),
				Server: s.Label(), Why: "see the errant-upstream findings, one per replica"})
		}
	} else if len(st.Channels) > 0 && len(a.replicasOf(s)) == 0 {
		f.Explain += " A replica that is never promoted and has no replicas of its own can also keep them: they never flow back to its source."
	}
	a.add(f)
}

// errantOnReplicas adds an errant-upstream finding for each async replica of the other nodes of node's Galera cluster
// that would receive node's errant transactions after moving to it, and returns how many it added. Each replica can commit
// empty transactions with those GTIDs, so it never applies them, without any change on the cluster.
func (a *analyzer) errantOnReplicas(node *Server, errant gtid.Set) int {
	cluster := append([]*Server{node}, a.peers(node)...)
	member := map[*Server]bool{}
	for _, m := range cluster {
		member[m] = true
	}
	added := 0
	seen := map[*Server]bool{}
	// Replicas of node itself get the transactions from its binary log, like any other: only the replicas of the other
	// nodes are offered to skip them.
	for _, r := range a.replicasOf(node) {
		seen[r] = true
	}
	for _, m := range cluster[1:] {
		for _, r := range a.replicasOf(m) {
			if member[r] || seen[r] || r.External || r.State.Flavor != MySQL {
				continue
			}
			seen[r] = true
			have := r.State.Executed
			for _, c := range r.State.Channels {
				have = have.Union(c.Retrieved) // received: the replica applies them
			}
			need := errant.Subtract(have)
			if need.Empty() {
				continue
			}
			n := need.Count()
			st := r.State
			fix := Fix{Title: "Mark them as done on this replica: commit an empty transaction with each GTID", Target: r.Node,
				Executable: true, Inject: true,
				Notes: []string{"The replica then never applies those transactions: right for local writes on " + node.Label() + " that were not meant to replicate (for example made with wsrep_on=OFF), wrong if they are real data changes.",
					"Nothing changes on the cluster. The replica's own replicas get the empty transactions too."}}
			gtids, all := need.GTIDs(a.o.MaxInject)
			switch {
			case st.GTIDMode() != "ON":
				fix.Executable, fix.Why = false, "gtid_mode is not ON on "+r.Label()
				fix.Statements = emptyTransactions(gtids)
			case !all:
				fix.Executable, fix.Why = false, fmt.Sprintf("%d transactions is more than --max-inject %d", n, a.o.MaxInject)
				sample := emptyTransactions(gtids[:min(len(gtids), 2)])
				fix.Statements = append(sample[:len(sample)-1], "-- ... the same for each GTID of "+need.String(), "SET GTID_NEXT = 'AUTOMATIC'")
			default:
				fix.Statements = emptyTransactions(gtids)
			}
			a.add(Finding{Severity: Warning, Code: "errant-upstream", Server: r.Label(),
				Title:   fmt.Sprintf("%d %s written only on cluster node %s: this replica gets them if it moves to that node", n, plural(n, "transaction", "transactions"), node.Label()),
				Details: []string{"not on this replica: " + need.String()},
				Explain: "If the replica moves to " + node.Label() + ", it applies these transactions, or stops with error 1236 once they are purged from that node's binary logs.",
				Fixes:   []Fix{fix}})
			added++
		}
	}
	return added
}

func (a *analyzer) errantMariaDB(s *Server, ups []*Server) {
	st := s.State
	compute := func() []gtid.MariaDB {
		srcPos := gtid.Pos{}
		var srcState []gtid.MariaDB
		for _, u := range ups {
			for d, g := range u.State.BinlogPos {
				if old, ok := srcPos[d]; !ok || g.Seq > old.Seq {
					srcPos[d] = g
				}
			}
			srcState = append(srcState, u.State.BinlogState...)
		}
		seen := map[string]bool{}
		var out []gtid.MariaDB
		add := func(g gtid.MariaDB) {
			if !seen[g.String()] {
				seen[g.String()] = true
				out = append(out, g)
			}
		}
		// Beyond the sources' binary logs in some domain.
		for _, g := range st.BinlogPos.Ahead(srcPos) {
			add(g)
		}
		// Written by this server itself (its server_id) and not in the sources' binary log state.
		for _, g := range st.BinlogState {
			if int64(g.Server) != st.ServerID {
				continue
			}
			found := false
			for _, sg := range srcState {
				if sg.Domain == g.Domain && sg.Server == g.Server && sg.Seq >= g.Seq {
					found = true
					break
				}
			}
			if !found {
				add(g)
			}
		}
		return out
	}
	errant := compute()
	if len(errant) > 0 && a.inCircle(s) {
		var keep []gtid.MariaDB
		for _, g := range errant {
			if int64(g.Server) != st.ServerID {
				keep = append(keep, g)
			}
		}
		errant = keep
	}
	for i := 0; i < a.o.Retries && len(errant) > 0; i++ {
		a.refresh(ups)
		errant = compute()
	}
	if len(errant) == 0 {
		return
	}
	a.errant[s] = true
	var gs, upNames []string
	for _, g := range errant {
		gs = append(gs, g.String())
	}
	for _, u := range ups {
		upNames = append(upNames, u.Label())
	}
	n := uint64(len(errant))
	a.add(Finding{Severity: Critical, Code: "errant-transactions", Server: s.Label(),
		Title:   fmt.Sprintf("Errant transactions in %d %s: this server's binary log has GTIDs that %s does not", n, plural(n, "domain", "domains"), strings.Join(upNames, ", ")),
		Details: []string{"last errant GTID per domain: " + strings.Join(gs, ","), "this server: gtid_binlog_pos " + st.BinlogPos.String() + ", gtid_slave_pos " + st.SlavePos.String()},
		Explain: "These transactions were written on this server directly. If it is promoted, the other replicas apply them; with gtid_strict_mode they can also stop replication with an out-of-order GTID error.",
		Fixes: []Fix{{Title: "Remove them from " + s.Label() + "'s binary log GTID state", Target: s.Node,
			Why:        "deletes all of " + s.Label() + "'s binary logs",
			Statements: []string{"STOP ALL SLAVES", "RESET MASTER", "SET GLOBAL gtid_slave_pos = " + quoteString(st.SlavePos.String()), "START ALL SLAVES"},
			Notes: []string{"The data changes stay on this server: compare with pt-table-checksum.",
				"If the local writes are in a domain of their own, FLUSH BINARY LOGS DELETE_DOMAIN_ID = (N) removes just that domain once its binary logs are purged."}}}})
}

// channels checks each replication channel of s.
func (a *analyzer) channels(s *Server) {
	st := s.State
	for _, c := range st.Channels {
		label := s.Label()
		src := c.Source.String()
		t := a.sourceOf(c)
		if t != nil {
			src = t.Label()
		}
		on := " (" + c.Label(st.Flavor) + ", from " + src + ")"
		key := label + "|" + c.Name

		// IO thread.
		switch {
		case c.IORunning == "Yes":
		case c.IOErrno == 0 && c.IORunning == "No":
			fix := Fix{Title: "Start it", Target: s.Node, Statements: []string{startStatement(st, "IO_THREAD", c)}, Executable: true}
			if _, gap := a.purgedGap[key]; gap && (c.AutoPosition || st.Flavor == MariaDB) {
				fix.Executable, fix.Why = false, "the source purged transactions it needs, so it would stop with error 1236: see the purged-transactions finding"
			}
			a.add(Finding{Severity: Warning, Code: "io-stopped", Server: label, Channel: c.Name,
				Title: "The IO thread is stopped" + on, Fixes: []Fix{fix}})
		default:
			e := explainIO(c.IOErrno, c.IOError)
			sev := Critical
			state := "stopped"
			if c.IORunning == "Connecting" {
				state = "trying to connect"
			}
			f := Finding{Severity: sev, Code: "io-error", Server: label, Channel: c.Name,
				Title:   fmt.Sprintf("The IO thread is %s: error %d%s", state, c.IOErrno, on),
				Details: []string{c.IOError}, Explain: e.text}
			switch e.kind {
			case kindNetwork:
				if c.IORunning == "No" {
					f.Fixes = []Fix{{Title: "Start it again once the cause is fixed", Target: s.Node,
						Statements: []string{startStatement(st, "IO_THREAD", c)}, Executable: true}}
				}
			case kindPurged:
				if _, ok := a.purgedGap[key]; ok {
					f.Explain += " See the purged-transactions finding for the fixes."
				}
			case kindAhead:
				f.Explain += " See the errant-transactions findings."
			case kindIdentity:
				f.Explain += " See the duplicate-server-id / duplicate-server-uuid findings."
			}
			a.add(f)
		}

		// SQL thread.
		switch {
		case c.SQLRunning == "Yes":
		case c.SQLErrno == 0:
			a.add(Finding{Severity: Warning, Code: "sql-stopped", Server: label, Channel: c.Name,
				Title: "The SQL thread is stopped" + on,
				Fixes: []Fix{{Title: "Start it", Target: s.Node, Statements: []string{startStatement(st, "SQL_THREAD", c)}, Executable: true}}})
		default:
			a.sqlError(s, c, on)
		}

		// Lag.
		if c.IORunning == "Yes" && c.SQLRunning == "Yes" && a.o.MaxLag > 0 && c.Lag > a.o.MaxLag {
			f := Finding{Severity: Warning, Code: "lag", Server: label, Channel: c.Name,
				Title:   fmt.Sprintf("%s seconds behind the source%s", strconv.FormatInt(c.Lag, 10), on),
				Explain: "The replica applies transactions slower than the source writes them: look for long transactions or tables without a primary key on the source, and at replica_parallel_workers on the replica."}
			if st.Flavor == MySQL {
				if backlog := c.Retrieved.Subtract(st.Executed).Count(); backlog > 0 {
					f.Details = append(f.Details, fmt.Sprintf("%d %s received but not applied yet", backlog, plural(backlog, "transaction", "transactions")))
				}
			}
			a.add(f)
		}

		// Auto-positioning.
		a.autoPosition(s, c, t, on)

		if len(c.Filters) > 0 {
			a.add(Finding{Severity: Info, Code: "filters", Server: label, Channel: c.Name, Title: "Replication filters are set" + on,
				Details: c.Filters,
				Explain: "Filtered transactions are recorded as empty transactions, so the GTID sets still match, but the data differs: a filtered replica is a poor failover candidate."})
		}
	}
}

func (a *analyzer) autoPosition(s *Server, c Channel, t *Server, on string) {
	st := s.State
	label := s.Label()
	key := label + "|" + c.Name
	fix := Fix{Title: "Switch to GTID auto-positioning", Target: s.Node, Executable: true,
		Statements: []string{stopStatement(st, "", c), autoPositionStatement(st, c), startStatement(st, "", c)}}
	if gap, ok := a.purgedGap[key]; ok {
		fix.Executable, fix.Why = false, "the source has purged transactions this replica does not have ("+gap+"): with GTIDs it could not connect"
	} else if a.errant[s] {
		fix.Executable, fix.Why = false, "fix the errant transactions first"
	} else if c.IORunning != "Yes" || c.SQLRunning != "Yes" {
		fix.Executable, fix.Why = false, "replication is not running: fix that first"
	} else if t == nil || t.Err != nil {
		fix.Executable, fix.Why = false, "the source was not read, so it cannot be checked for purged transactions"
	}
	if st.Flavor == MySQL {
		if c.AutoPosition || st.GTIDMode() != "ON" || (t != nil && t.Err == nil && t.State.GTIDMode() != "ON") {
			return
		}
		a.add(Finding{Severity: Warning, Code: "auto-position", Server: label, Channel: c.Name,
			Title:   "Replicates by binary log file and position, not GTID auto-positioning" + on,
			Explain: "With auto-positioning the replica finds its place in any source's binary logs from its GTIDs, so it can be moved to another source after a failover.",
			Fixes:   []Fix{fix}})
		return
	}
	switch {
	case strings.EqualFold(c.UsingGTID, "No"):
		a.add(Finding{Severity: Warning, Code: "auto-position", Server: label, Channel: c.Name,
			Title:   "Replicates by binary log file and position (Using_Gtid: No)" + on,
			Explain: "With MASTER_USE_GTID the replica finds its place in any source's binary logs from its GTID position, so it can be moved to another source after a failover.",
			Fixes:   []Fix{fix}})
	case strings.EqualFold(c.UsingGTID, "Current_Pos"):
		fix.Title = "Switch to MASTER_USE_GTID = slave_pos"
		a.add(Finding{Severity: Info, Code: "current-pos", Server: label, Channel: c.Name,
			Title:   "Uses MASTER_USE_GTID = current_pos" + on,
			Explain: "current_pos also counts transactions written on the replica itself, so a local write can make it ask the source for a position the source never had. slave_pos is the recommended setting.",
			Fixes:   []Fix{fix}})
	}
}

// sqlError reports an SQL thread error and how to get past it.
func (a *analyzer) sqlError(s *Server, c Channel, on string) {
	st := s.State
	label := s.Label()
	e := explainSQL(c.SQLErrno, c.SQLError)
	f := Finding{Severity: Critical, Code: "sql-error", Server: label, Channel: c.Name,
		Title:   fmt.Sprintf("The SQL thread stopped on error %d%s", c.SQLErrno, on),
		Explain: e.text}
	// The workers' errors say what failed; the coordinator's only points at them.
	for _, w := range c.Workers {
		if w.Errno != 0 {
			f.Details = append(f.Details, fmt.Sprintf("worker %d: error %d: %s", w.ID, w.Errno, w.Error))
		}
	}
	if len(f.Details) == 0 {
		f.Details = []string{c.SQLError}
	}
	if c.FailedGTID != "" {
		f.Details = append(f.Details, "failing transaction: "+c.FailedGTID)
	} else if len(c.FailedGTIDs) > 1 {
		f.Details = append(f.Details, "failing transactions: "+strings.Join(c.FailedGTIDs, ", "))
	}
	retry := Fix{Title: "Retry the transaction", Target: s.Node, Statements: []string{startStatement(st, "SQL_THREAD", c)}, Executable: true}
	switch e.kind {
	case kindTransient:
		f.Fixes = []Fix{retry}
	case kindData, kindSchema:
		skip := Fix{Title: "Skip the failing transaction", Target: s.Node, Executable: true, Inject: true,
			Notes: []string{"Skipping throws the transaction's changes away on this replica, so its data differs from the source's afterwards: check it with pt-table-checksum and repair it with pt-table-sync."}}
		if e.kind == kindSchema {
			skip.Notes = append(skip.Notes, "Often better: create or fix the table or database on the replica so it matches the source, then retry the transaction.")
		}
		if st.Flavor == MySQL {
			switch {
			case c.FailedGTID != "" && st.GTIDMode() == "ON":
				skip.Statements = append(emptyTransactions([]string{c.FailedGTID}), startStatement(st, "SQL_THREAD", c))
			case len(c.FailedGTIDs) > 1:
				skip.Executable, skip.Why = false, "several workers failed on different transactions: fix them one at a time"
			default:
				skip.Executable, skip.Why = false, "the failing transaction's GTID was not found (see performance_schema.replication_applier_status_by_worker)"
			}
		} else {
			if c.Name != "" {
				skip.Statements = append(skip.Statements, "SET @@SESSION.default_master_connection = "+quoteString(c.Name))
			}
			skip.Statements = append(skip.Statements, "SET GLOBAL sql_slave_skip_counter = 1", startStatement(st, "SQL_THREAD", c))
		}
		if a.galera(s) {
			skip.Executable, skip.Why = false, galeraSkipWhy
		}
		f.Fixes = []Fix{skip}
		if e.kind == kindSchema {
			f.Fixes = append(f.Fixes, Fix{Title: "After fixing the table, retry", Target: s.Node, Statements: retry.Statements, Why: "fix the table first"})
		}
	default:
		f.Fixes = []Fix{{Title: "Retry once the cause is fixed", Target: s.Node, Statements: retry.Statements, Why: "the cause needs a look first"}}
	}
	a.add(f)
}
