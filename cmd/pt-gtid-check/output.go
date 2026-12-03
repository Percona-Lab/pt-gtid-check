package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Percona-Lab/pt-gtid-check/gtidcheck"
)

func (t *tool) printf(format string, a ...any) { fmt.Fprintf(t.out, format, a...) }

func (t *tool) severity(s gtidcheck.Severity) string {
	k := t.col
	switch s {
	case gtidcheck.Critical:
		return k.boldRed + "CRITICAL" + k.reset
	case gtidcheck.Warning:
		return k.boldYellow + "WARNING " + k.reset
	}
	return k.dim + "INFO    " + k.reset
}

func flavorName(st gtidcheck.State, s *gtidcheck.Server) string {
	name := "MySQL"
	low := strings.ToLower(st.Var("version_comment"))
	switch {
	case st.Flavor == gtidcheck.MariaDB:
		name = "MariaDB"
	case st.Galera || s.ClusterName != "":
		name = "PXC"
	case strings.Contains(low, "percona"):
		name = "Percona Server"
	case s.Aurora:
		name = "Aurora MySQL"
	}
	return name + " " + strings.SplitN(st.Version, "-", 2)[0]
}

// role is how the server fits in the topology.
func role(s *gtidcheck.Server) string {
	switch {
	case s.External:
		return s.Reason + " (outside the topology)"
	case s.Primary:
		return "top of the topology"
	}
	return s.Reason
}

func channelSummary(st gtidcheck.State, c gtidcheck.Channel) string {
	name := ""
	if c.Name != "" {
		name = "[" + c.Name + "] "
	}
	lag := "lag -"
	if c.Lag >= 0 {
		lag = fmt.Sprintf("lag %ds", c.Lag)
	}
	pos := "file/pos"
	if c.AutoPosition {
		pos = "auto-position"
	}
	if st.Flavor == gtidcheck.MariaDB {
		pos = "gtid " + strings.ToLower(c.UsingGTID)
	}
	return fmt.Sprintf("%sIO %s, SQL %s, %s, %s", name, c.IORunning, c.SQLRunning, lag, pos)
}

func (t *tool) printTopology(r *result) {
	k := t.col
	for _, n := range t.notes {
		t.printf("%sNote: %s%s\n", k.dim, n, k.reset)
	}
	t.printf("%sTopology%s (%d %s, from %s):\n", k.bold, k.reset, len(r.topo.Members), pluralS(len(r.topo.Members), "server", "servers"), r.root.Label())
	for _, s := range r.servers {
		if s.Err != nil {
			t.printf("  %-30s %s%s%s\n", s.Label(), k.red, "not read: "+s.Err.Error(), k.reset)
			continue
		}
		st := s.State
		mode := "gtid_mode " + st.GTIDMode()
		if st.Flavor == gtidcheck.MariaDB {
			mode = "gtid_strict_mode " + strings.ToUpper(st.Var("gtid_strict_mode"))
		}
		t.printf("  %-30s %s\n  %-30s %s%s, %s%s\n", s.Label(), role(s), "", k.dim, flavorName(st, s), mode, k.reset)
		for _, c := range st.Channels {
			t.printf("  %-30s %s%s%s\n", "", k.dim, channelSummary(st, c), k.reset)
		}
	}
	for _, f := range r.topo.Failures {
		if !f.Required {
			t.printf("  %-30s %sinventory node not reached: %v%s\n", f.Label(), k.dim, f.Err, k.reset)
		}
	}
	for _, n := range r.topo.Notes {
		t.printf("  %s%s%s\n", k.dim, n, k.reset)
	}
	t.printf("\n")
}

func pluralS(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// printFindings prints the findings; full adds the explanations and the fixes.
func (t *tool) printFindings(fs []gtidcheck.Finding, full bool) {
	k := t.col
	if len(fs) == 0 {
		return
	}
	t.printf("%sFindings:%s\n", k.bold, k.reset)
	for _, f := range fs {
		t.printf("  %s %s%s%s\n", t.severity(f.Severity), k.bold, f.Server, k.reset)
		t.printf("           %s\n", f.Title)
		for _, d := range f.Details {
			t.printf("           %s%s%s\n", k.dim, indent(d, "           "), k.reset)
		}
		if full {
			if f.Explain != "" {
				t.printf("           %s\n", indent(wrap(f.Explain, 88), "           "))
			}
			for _, x := range f.Fixes {
				t.printFix(x, "           ")
			}
		}
		t.printf("\n")
	}
}

func (t *tool) printFix(x gtidcheck.Fix, pad string) {
	k := t.col
	tag := k.green + "[runs with --execute]" + k.reset
	switch {
	case x.Executable && gtidcheck.InjectsEmpty(x):
		tag = k.yellow + "[runs with --execute --allow-inject-empty]" + k.reset
	case !x.Executable:
		tag = k.dim + "[run by hand: " + x.Why + "]" + k.reset
	}
	t.printf("%s%sFix:%s %s, on %s %s\n", pad, k.boldCyan, k.reset, x.Title, x.Server, tag)
	for _, s := range x.Statements {
		t.printf("%s  %s\n", pad, terminate(s))
	}
	for _, n := range x.Notes {
		t.printf("%s  %s%s%s\n", pad, k.dim, indent(wrap(n, 86), pad+"  "), k.reset)
	}
}

func (t *tool) printSummary(r *result, command string) {
	k := t.col
	var crit, warn, info int
	for _, f := range r.findings {
		switch f.Severity {
		case gtidcheck.Critical:
			crit++
		case gtidcheck.Warning:
			warn++
		default:
			info++
		}
	}
	checked := 0
	for _, s := range r.servers {
		if !s.External && s.Err == nil {
			checked++
		}
	}
	if crit+warn == 0 {
		t.printf("%sOK%s: no problems found on %d %s", k.boldGreen, k.reset, checked, pluralS(checked, "server", "servers"))
		if info > 0 {
			t.printf(" (%d %s)", info, pluralS(info, "note", "notes"))
		}
		t.printf(".\n")
		return
	}
	t.printf("%d critical, %d %s, %d %s on %d %s.\n", crit, warn, pluralS(warn, "warning", "warnings"), info,
		pluralS(info, "note", "notes"), checked, pluralS(checked, "server", "servers"))
	if command == "check" {
		t.printf("Run %s diagnose for the reasons, and %s fix for the fixes (same options).\n", toolName, toolName)
	}
}

func (t *tool) printFixes(r *result) {
	k := t.col
	n := 0
	for _, f := range r.findings {
		if len(f.Fixes) == 0 {
			continue
		}
		n++
		t.printf("%s[%d]%s %s %s%s%s\n", k.bold, n, k.reset, t.severity(f.Severity), k.bold, f.Server, k.reset)
		t.printf("    %s\n", f.Title)
		for _, d := range f.Details {
			t.printf("    %s%s%s\n", k.dim, indent(d, "    "), k.reset)
		}
		for i, x := range f.Fixes {
			if i > 0 {
				t.printf("\n")
			}
			t.printFix(x, "    ")
		}
		t.printf("\n")
	}
	if n == 0 {
		t.printf("Nothing to fix.\n")
	}
	t.printSummary(r, "fix")
	runnable, inject := 0, 0
	for _, f := range r.findings {
		for _, x := range f.Fixes {
			if x.Executable {
				runnable++
				if gtidcheck.InjectsEmpty(x) {
					inject++
				}
				break
			}
		}
	}
	switch {
	case runnable > 0:
		t.printf("Run %s fix --execute to run the fixes marked [runs with --execute], one at a time after asking.\n", toolName)
		if inject > 0 {
			t.printf("The fixes marked [runs with --execute --allow-inject-empty] commit empty transactions: they run only with\n--allow-inject-empty as well. Check the data first.\n")
		}
	case n > 0:
		t.printf("None of these fixes is run by %s: decide whether you need them, and run them by hand.\n", toolName)
	}
}

// terminate adds the semicolon to a statement, before a trailing comment. A comment line is left as it is.
func terminate(s string) string {
	if strings.HasPrefix(s, "--") {
		return s
	}
	if i := strings.Index(s, "  --"); i >= 0 {
		return s[:i] + ";" + s[i:]
	}
	return s + ";"
}

func (t *tool) printDiagnose(r *result) {
	k := t.col
	s := r.target
	if s == nil {
		t.printf("%s was not found in the topology.\n", t.start.Label())
		return
	}
	t.printTopology(r)
	t.printf("%s=== %s ===%s\n", k.boldCyan, s.Label(), k.reset)
	if s.Err != nil {
		t.printf("Could not read its state: %v\n", s.Err)
		return
	}
	st := s.State
	t.printf("Server:     %s, server_id %d", flavorName(st, s), st.ServerID)
	if st.ServerUUID != "" {
		t.printf(", server_uuid %s", st.ServerUUID)
	}
	t.printf("\nRole:       %s\n", role(s))
	var settings []string
	names := []string{"gtid_mode", "enforce_gtid_consistency", "log_bin", "log_replica_updates", "log_slave_updates",
		"binlog_format", "read_only", "super_read_only", "replica_parallel_workers", "slave_parallel_workers",
		"replica_preserve_commit_order"}
	if st.Flavor == gtidcheck.MariaDB {
		names = []string{"gtid_strict_mode", "gtid_domain_id", "log_bin", "log_slave_updates", "binlog_format", "read_only",
			"slave_parallel_threads"}
	}
	aliases := map[string]string{"log_slave_updates": "log_replica_updates", "slave_parallel_workers": "replica_parallel_workers"}
	for _, n := range names {
		if newer, ok := aliases[n]; ok && st.Flavor == gtidcheck.MySQL {
			if _, has := st.Vars[newer]; has {
				continue
			}
		}
		if v, ok := st.Vars[n]; ok {
			settings = append(settings, n+"="+v)
		}
	}
	t.printf("Settings:   %s\n", indent(wrap(strings.Join(settings, ", "), 88), "            "))
	if st.Flavor == gtidcheck.MySQL {
		t.printf("Executed:   %s (%d transactions)\n", orNone(st.Executed.String()), st.Executed.Count())
		t.printf("Purged:     %s\n", orNone(st.Purged.String()))
	} else {
		t.printf("gtid_binlog_pos:  %s\ngtid_slave_pos:   %s\ngtid_current_pos: %s\n", orNone(st.BinlogPos.String()),
			orNone(st.SlavePos.String()), orNone(st.CurrentPos.String()))
		if st.OldestBinlogKnown {
			t.printf("Oldest binary log %s starts after: %s\n", st.OldestBinlog, orNone(st.OldestBinlogGTIDs.String()))
		}
	}
	for _, c := range st.Channels {
		t.printf("\n%s%s%s from %s", k.bold, strings.ToUpper(c.Label(st.Flavor)[:1])+c.Label(st.Flavor)[1:], k.reset, c.Source)
		if c.SourceUUID != "" {
			t.printf(" (server_uuid %s)", c.SourceUUID)
		}
		t.printf("\n  %s\n", channelSummary(st, c))
		if c.SQLState != "" {
			t.printf("  SQL thread state: %s\n", c.SQLState)
		}
		if c.IOError != "" {
			t.printf("  IO error %d: %s\n", c.IOErrno, c.IOError)
		}
		if c.SQLError != "" {
			t.printf("  SQL error %d: %s\n", c.SQLErrno, c.SQLError)
		}
		if st.Flavor == gtidcheck.MySQL {
			t.printf("  Retrieved: %s\n", orNone(c.Retrieved.String()))
			if b := c.Retrieved.Subtract(st.Executed); !b.Empty() {
				t.printf("  Received, not applied yet: %d %s\n", b.Count(), pluralS(int(b.Count()), "transaction", "transactions"))
			}
		} else if len(c.IOPos) > 0 {
			t.printf("  Gtid_IO_Pos: %s\n", c.IOPos)
		}
		for _, w := range c.Workers {
			if w.Applied == "" && w.Applying == "" && w.Errno == 0 {
				continue // idle
			}
			line := fmt.Sprintf("  worker %d:", w.ID)
			if w.Applied != "" {
				line += " last applied " + w.Applied + ","
			}
			if w.Applying != "" {
				line += " applying " + w.Applying + ","
			}
			line = strings.TrimSuffix(line, ",")
			if w.Errno != 0 {
				line += fmt.Sprintf(", error %d: %s", w.Errno, w.Error)
			}
			t.printf("%s\n", line)
		}
		if src := sourceServer(r, t, c); src != nil && src.Err == nil && st.Flavor == gtidcheck.MySQL && src.State.Flavor == gtidcheck.MySQL {
			behind := src.State.Executed.Subtract(st.Executed)
			t.printf("  On the source, not here yet: %d %s", behind.Count(), pluralS(int(behind.Count()), "transaction", "transactions"))
			if !behind.Empty() && behind.Count() <= 20 {
				t.printf(" (%s)", behind)
			}
			t.printf("\n")
		}
	}
	var mine, others []gtidcheck.Finding
	for _, f := range r.findings {
		if f.Server == s.Label() || strings.Contains(f.Server, s.Label()+",") || strings.HasSuffix(f.Server, ", "+s.Label()) {
			mine = append(mine, f)
		} else {
			others = append(others, f)
		}
	}
	t.printf("\n")
	if len(mine) == 0 {
		t.printf("%sNo problems found on %s.%s\n", k.boldGreen, s.Label(), k.reset)
	} else {
		t.printFindings(mine, true)
	}
	if len(others) > 0 {
		t.printf("Other servers: %d %s (run %s check).\n", len(others), pluralS(len(others), "finding", "findings"), toolName)
	}
}

func sourceServer(r *result, t *tool, c gtidcheck.Channel) *gtidcheck.Server {
	for _, s := range r.servers {
		if t.matcher.SameServer(c.Source, s.Member) {
			return s
		}
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func indent(s, pad string) string { return strings.ReplaceAll(s, "\n", "\n"+pad) }

// wrap breaks text into lines of at most width characters.
func wrap(s string, width int) string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, w := range strings.Fields(para) {
			if line != "" && len(line)+1+len(w) > width {
				lines = append(lines, line)
				line = ""
			}
			if line != "" {
				line += " "
			}
			line += w
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// JSON output.

type jsonChannel struct {
	Source string `json:"source"`
	gtidcheck.Channel
	Retrieved string `json:"retrieved_gtid_set,omitempty"`
	IOPos     string `json:"gtid_io_pos,omitempty"`
}

type jsonServer struct {
	Server     string            `json:"server"`
	Role       string            `json:"role"`
	External   bool              `json:"outside_topology,omitempty"`
	Error      string            `json:"error,omitempty"`
	Flavor     string            `json:"flavor,omitempty"`
	Version    string            `json:"version,omitempty"`
	ServerID   int64             `json:"server_id,omitempty"`
	ServerUUID string            `json:"server_uuid,omitempty"`
	Settings   map[string]string `json:"settings,omitempty"`
	Executed   string            `json:"gtid_executed,omitempty"`
	Purged     string            `json:"gtid_purged,omitempty"`
	BinlogPos  string            `json:"gtid_binlog_pos,omitempty"`
	SlavePos   string            `json:"gtid_slave_pos,omitempty"`
	CurrentPos string            `json:"gtid_current_pos,omitempty"`
	Channels   []jsonChannel     `json:"channels,omitempty"`
}

type jsonApplied struct {
	Finding string `json:"finding"`
	Fix     string `json:"fix"`
	Server  string `json:"server"`
	Result  string `json:"result"` // applied, skipped, failed, declined
	Detail  string `json:"detail,omitempty"`
}

type jsonReport struct {
	Tool     string              `json:"tool"`
	Version  string              `json:"version"`
	Command  string              `json:"command"`
	Server   string              `json:"server"`
	Root     string              `json:"top_of_topology,omitempty"`
	Notes    []string            `json:"notes,omitempty"`
	Servers  []jsonServer        `json:"servers,omitempty"`
	Missing  []string            `json:"unidentified_replicas,omitempty"`
	Findings []gtidcheck.Finding `json:"findings"`
	Applied  []jsonApplied       `json:"applied,omitempty"`
	Error    string              `json:"error,omitempty"`
}

var jsonSettings = []string{"gtid_mode", "enforce_gtid_consistency", "log_bin", "log_replica_updates", "log_slave_updates",
	"binlog_format", "read_only", "super_read_only", "gtid_strict_mode", "gtid_domain_id"}

func (t *tool) writeJSON(command string, r *result, applied []jsonApplied) int {
	rep := jsonReport{Tool: toolName, Version: Version, Command: command, Server: t.start.Label(), Root: r.root.Label(),
		Notes: t.notes, Missing: r.topo.Gaps, Findings: r.findings, Applied: applied}
	if rep.Findings == nil {
		rep.Findings = []gtidcheck.Finding{}
	}
	for _, s := range r.servers {
		js := jsonServer{Server: s.Label(), Role: role(s), External: s.External}
		if s.Err != nil {
			js.Error = s.Err.Error()
		} else {
			st := s.State
			js.Flavor, js.Version, js.ServerID, js.ServerUUID = st.Flavor, st.Version, st.ServerID, st.ServerUUID
			js.Settings = map[string]string{}
			for _, n := range jsonSettings {
				if v, ok := st.Vars[n]; ok {
					js.Settings[n] = v
				}
			}
			if st.Flavor == gtidcheck.MySQL {
				js.Executed, js.Purged = st.Executed.String(), st.Purged.String()
			} else {
				js.BinlogPos, js.SlavePos, js.CurrentPos = st.BinlogPos.String(), st.SlavePos.String(), st.CurrentPos.String()
			}
			for _, c := range st.Channels {
				jc := jsonChannel{Source: c.Source.String(), Channel: c}
				if st.Flavor == gtidcheck.MySQL {
					jc.Retrieved = c.Retrieved.String()
				} else {
					jc.IOPos = c.IOPos.String()
				}
				js.Channels = append(js.Channels, jc)
			}
		}
		rep.Servers = append(rep.Servers, js)
	}
	for _, f := range r.topo.Failures {
		if f.Required {
			rep.Servers = append(rep.Servers, jsonServer{Server: f.Label(), Role: f.Reason, Error: f.Err.Error()})
		}
	}
	enc := json.NewEncoder(t.out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return exitError
	}
	return exitCode(r.findings)
}
