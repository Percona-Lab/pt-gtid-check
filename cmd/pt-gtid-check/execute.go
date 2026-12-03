package main

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/Percona-Lab/pt-gtid-check/gtidcheck"
)

type job struct {
	finding gtidcheck.Finding
	fix     gtidcheck.Fix
}

// execute runs the first runnable fix of each finding, one at a time. Before each, it checks the topology again
// and runs the fix only if the same problem, with the same fix, is still there.
func (t *tool) execute(r *result) int {
	text := t.o.format == "text"
	var jobs []job
	for _, f := range r.findings {
		for _, x := range f.Fixes {
			if x.Executable {
				jobs = append(jobs, job{f, x})
				break
			}
		}
	}
	if text {
		t.printTopology(r)
		if len(jobs) == 0 {
			t.printf("No fix can be run as SQL. Run %s fix without --execute for the steps to take by hand.\n", toolName)
			t.printSummary(r, "fix")
			return exitCode(r.findings)
		}
	}
	var applied []jsonApplied
	failed := false
	k := t.col
	for i, j := range jobs {
		rec := jsonApplied{Finding: j.finding.ID, Fix: j.fix.Title, Server: j.fix.Server}
		if text {
			t.printf("%s[%d/%d]%s %s %s%s%s\n    %s\n", k.bold, i+1, len(jobs), k.reset, t.severity(j.finding.Severity), k.bold, j.finding.Server, k.reset, j.finding.Title)
			t.printFix(j.fix, "    ")
		}
		if gtidcheck.InjectsEmpty(j.fix) && !t.o.allowInject {
			rec.Result, rec.Detail = "skipped", "commits empty transactions or skips one: needs --allow-inject-empty"
			applied = append(applied, rec)
			if text {
				t.printf("    %sNot run: it commits empty transactions (or skips one); add --allow-inject-empty to run it, after checking the data.%s\n\n", k.yellow, k.reset)
			}
			continue
		}
		if !t.o.yes && !t.confirm(fmt.Sprintf("    Run on %s? [y/N] ", j.fix.Server)) {
			rec.Result = "declined"
			applied = append(applied, rec)
			if text {
				t.printf("    Not run.\n\n")
			}
			continue
		}
		fresh, err := t.collect()
		if err != nil {
			return t.fatal("fix", err)
		}
		if !stillThere(fresh, j) {
			rec.Result, rec.Detail = "skipped", "the problem changed since it was checked"
			applied = append(applied, rec)
			if text {
				t.printf("    %sNot run: the problem changed since it was checked. Run %s fix again.%s\n\n", k.yellow, toolName, k.reset)
			}
			continue
		}
		if onGalera(fresh, j.fix) && !gtidcheck.AllowedOnGalera(j.fix.Statements) {
			rec.Result, rec.Detail = "skipped", "refused on a Galera/PXC node"
			applied = append(applied, rec)
			if text {
				t.printf("    %sNot run: %s is a Galera/PXC node, where %s only starts, stops and auto-positions replication.%s\n\n", k.yellow, j.fix.Server, toolName, k.reset)
			}
			continue
		}
		if err := t.apply(j.fix); err != nil {
			rec.Result, rec.Detail = "failed", err.Error()
			applied = append(applied, rec)
			failed = true
			if text {
				t.printf("    %sFailed: %v%s\n    Stopping here.\n\n", k.boldRed, err, k.reset)
			}
			break
		}
		rec.Result = "applied"
		applied = append(applied, rec)
		if text {
			t.printf("    %sDone.%s\n\n", k.boldGreen, k.reset)
		}
	}

	final, err := t.collect()
	if err != nil {
		return t.fatal("fix", err)
	}
	if !text {
		code := t.writeJSON("fix", final, applied)
		if failed {
			return exitError
		}
		return code
	}
	t.printf("%sAfter the fixes:%s\n", k.bold, k.reset)
	t.printFindings(final.findings, false)
	t.printSummary(final, "fix")
	if failed {
		return exitError
	}
	return exitCode(final.findings)
}

func (t *tool) confirm(prompt string) bool {
	t.printf("%s", prompt)
	line, err := t.in.ReadString('\n')
	if err != nil && line == "" {
		t.printf("\n")
		return false
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// onGalera tells whether the fix's target is a Galera/PXC node, from the fresh check. A second guard: the analysis
// already keeps such fixes from running.
func onGalera(r *result, x gtidcheck.Fix) bool {
	for _, s := range r.servers {
		if strings.EqualFold(s.Node.Addr.String(), x.Target.Addr.String()) && (s.State.Galera || s.ClusterName != "") {
			return true
		}
	}
	return false
}

// stillThere tells whether the fresh check has the same finding with the same fix.
func stillThere(r *result, j job) bool {
	for _, f := range r.findings {
		if f.ID != j.finding.ID {
			continue
		}
		for _, x := range f.Fixes {
			if x.Executable && x.Title == j.fix.Title && strings.EqualFold(x.Target.Addr.String(), j.fix.Target.Addr.String()) &&
				reflect.DeepEqual(x.Statements, j.fix.Statements) {
				return true
			}
		}
	}
	return false
}

// apply runs a fix's statements in order on one connection (SET GTID_NEXT is a session setting).
func (t *tool) apply(x gtidcheck.Fix) error {
	db, err := t.prober.connect(t.ctx, x.Target)
	if err != nil {
		return err
	}
	conn, err := db.Conn(t.ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, s := range x.Statements {
		if strings.HasPrefix(strings.TrimSpace(s), "--") {
			continue
		}
		if _, err := conn.ExecContext(t.ctx, s); err != nil {
			conn.ExecContext(t.ctx, "ROLLBACK")
			if strings.Contains(strings.Join(x.Statements, " "), "GTID_NEXT") {
				conn.ExecContext(t.ctx, "SET GTID_NEXT = 'AUTOMATIC'")
			}
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}
