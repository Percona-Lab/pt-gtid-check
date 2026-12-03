package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Percona-Lab/pt-gtid-check/gtidcheck"
	"github.com/Percona-Lab/pt-gtid-check/topology"
)

func runArgs(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestArguments(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // no configuration files
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, "Usage:"},
		{[]string{"help"}, 0, "Commands:"},
		{[]string{"--version"}, 0, "pt-gtid-check 0.1.4"},
		{nil, 1, "give a SERVER"},
		{[]string{"diagnose"}, 1, "pt-gtid-check diagnose h=10.0.0.1"},
		{[]string{"h=a", "h=b"}, 1, "give one SERVER"},
		{[]string{"--nope", "h=a"}, 1, "unknown option --nope"},
		{[]string{"h=a", "--format", "xml"}, 1, `invalid --format "xml"`},
		{[]string{"h=a", "--execute"}, 1, "go with the fix command"},
		{[]string{"diagnose", "h=a", "--allow-inject-empty"}, 1, "go with the fix command"},
		{[]string{"fix", "h=a", "--allow-skip"}, 1, "unknown option --allow-skip"},
		{[]string{"fix", "h=a", "--execute", "--format", "json"}, 1, "needs --yes"},
		{[]string{"h=a", "--recursion-method", "magic"}, 1, `invalid --recursion-method "magic"`},
		{[]string{"h=a,x=1"}, 1, `unknown DSN key "x"`},
		{[]string{"h=a", "--max-lag", "-1"}, 1, "--max-lag 0 or more"},
	}
	for _, c := range cases {
		code, out, errOut := runArgs("", c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%v: exit %d, output %q %q; want exit %d with %q", c.args, code, out, errOut, c.code, c.want)
		}
	}
}

func TestCommandAfterOptions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	// The command can also follow the options: pt-gtid-check --format json fix h=...
	code, _, errOut := runArgs("", "--max-lag", "5", "fix", "h=a", "--execute", "--format", "json")
	if code != 1 || !strings.Contains(errOut, "needs --yes") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestParseSpec(t *testing.T) {
	cases := map[string]topology.Node{
		"db1=10.0.0.1:3307": {Alias: "db1", Addr: topology.Addr{Host: "10.0.0.1", Port: 3307}},
		"10.0.0.2:3306":     {Alias: "10.0.0.2:3306", Addr: topology.Addr{Host: "10.0.0.2", Port: 3306}},
		"db3":               {Alias: "db3:3306", Addr: topology.Addr{Host: "db3", Port: 3306}},
	}
	for in, want := range cases {
		got, err := parseSpec(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"a=h:0", "a=h:x", "=h:1"} {
		if _, err := parseSpec(in); err == nil {
			t.Errorf("%q should fail", in)
		}
	}
}

func TestConfigFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.WriteFile(filepath.Join(home, ".percona-toolkit.conf"), []byte("user=percona\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".pt-gtid-check.conf"), []byte("max-lag = 60\n--\nh=primary\n"), 0o600)
	got, err := configArgs([]string{"--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--user=percona", "--max-lag=60", "--format", "json", "h=primary"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShortOptions(t *testing.T) {
	var o options
	fs := newFlagSet(&o)
	pos, err := parseArgs(fs, []string{"h=p", "-u", "me", "-p", "secret", "-P", "3307", "-h", "host", "-S", "/s", "-F", "/f", "--yes"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pos, []string{"h=p"}) || o.user != "me" || o.password != "secret" || o.port != "3307" ||
		o.host != "host" || o.socket != "/s" || o.defaultsFile != "/f" || !o.yes {
		t.Fatalf("options = %+v", o)
	}
}

func TestStillThere(t *testing.T) {
	fix := gtidcheck.Fix{Title: "Start it", Target: topology.Node{Addr: topology.Addr{Host: "h", Port: 1}},
		Statements: []string{"START REPLICA SQL_THREAD"}, Executable: true}
	f := gtidcheck.Finding{ID: "sql-stopped|h:1|", Fixes: []gtidcheck.Fix{fix}}
	j := job{f, fix}
	if !stillThere(&result{findings: []gtidcheck.Finding{f}}, j) {
		t.Error("same finding")
	}
	changed := f
	changed.Fixes = []gtidcheck.Fix{fix}
	changed.Fixes[0].Statements = []string{"START REPLICA SQL_THREAD FOR CHANNEL 'x'"}
	if stillThere(&result{findings: []gtidcheck.Finding{changed}}, j) || stillThere(&result{}, j) {
		t.Error("a changed or gone finding is not still there")
	}
}

func TestWrap(t *testing.T) {
	if got := wrap("aaa bbb ccc", 7); got != "aaa bbb\nccc" {
		t.Errorf("got %q", got)
	}
}

// TestLive runs against a real server: PT_GTID_CHECK_TEST_DSN=h=127.0.0.1,u=root go test ./...
func TestLive(t *testing.T) {
	d := os.Getenv("PT_GTID_CHECK_TEST_DSN")
	if d == "" {
		t.Skip("set PT_GTID_CHECK_TEST_DSN to run")
	}
	t.Setenv("HOME", t.TempDir())
	code, out, errOut := runArgs("", d, "--color", "never")
	if code == 1 || !strings.Contains(out, "Topology") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = runArgs("", "diagnose", d, "--format", "json")
	if code == 1 || !strings.Contains(out, `"command": "diagnose"`) {
		t.Fatalf("json: exit %d\n%s", code, out)
	}
}

func TestTerminate(t *testing.T) {
	cases := map[string]string{
		"SET GLOBAL x = 1":                   "SET GLOBAL x = 1;",
		"SET PERSIST y = WARN  -- then look": "SET PERSIST y = WARN;  -- then look",
		"-- wait for it":                     "-- wait for it",
	}
	for in, want := range cases {
		if got := terminate(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The fix command offers --execute only when a fix can run with it.
func TestFixHint(t *testing.T) {
	byHand := gtidcheck.Fix{Title: "Restart", Server: "h:1", Statements: []string{"SET GLOBAL x = 1"}, Why: "needs a restart"}
	runs := gtidcheck.Fix{Title: "Start", Server: "h:1", Statements: []string{"START REPLICA"}, Executable: true}
	for _, c := range []struct {
		fix  gtidcheck.Fix
		want string
	}{{byHand, "run them by hand"}, {runs, "fix --execute"}} {
		var out bytes.Buffer
		tl := &tool{o: &options{}, out: &out}
		tl.printFixes(&result{findings: []gtidcheck.Finding{{Severity: gtidcheck.Critical, Server: "h:1", Title: "x", Fixes: []gtidcheck.Fix{c.fix}}}})
		if !strings.Contains(out.String(), c.want) || (c.fix.Executable == false && strings.Contains(out.String(), "--execute")) {
			t.Errorf("%s: %s", c.fix.Title, out.String())
		}
	}
}

// Every fix that commits empty transactions is labelled, and needs --allow-inject-empty.
func TestInjectLabel(t *testing.T) {
	inject := gtidcheck.Fix{Title: "Inject", Server: "h:1", Executable: true,
		Statements: []string{"SET GTID_NEXT = 'u:1'", "BEGIN", "COMMIT", "SET GTID_NEXT = 'AUTOMATIC'"}}
	var out bytes.Buffer
	tl := &tool{o: &options{}, out: &out}
	tl.printFixes(&result{findings: []gtidcheck.Finding{{Severity: gtidcheck.Critical, Server: "h:1", Title: "x", Fixes: []gtidcheck.Fix{inject}}}})
	if !strings.Contains(out.String(), "[runs with --execute --allow-inject-empty]") || !strings.Contains(out.String(), "only with\n--allow-inject-empty") {
		t.Errorf("%s", out.String())
	}
}
