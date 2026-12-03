// pt-gtid-check verifies GTID replication across a MySQL or MariaDB topology, explains what is wrong with a
// replica, and prints (and, on request, runs) the statements that fix it.
package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Percona-Lab/pt-gtid-check/gtidcheck"
	"github.com/Percona-Lab/pt-gtid-check/topology"
)

const toolName = "pt-gtid-check"

// Set with -ldflags "-X main.Version=... -X main.Commit=... -X main.Build=...".
var (
	Version = "0.1.4"
	Commit  = "unknown"
	Build   = "unknown"
)

const (
	exitOK       = 0
	exitError    = 1
	exitProblems = 2
)

type options struct {
	inventory, replicas, recursionMethod, format, color string
	maxLag                                              int64
	maxInject                                           uint64
	connectTimeout                                      int
	execute, yes, allowInject, version, help            bool
	host, port, user, password, socket, defaultsFile    string
	charset, sslMode                                    string
	askPass, passwordSet                                bool
}

const usageText = `Usage:
  pt-gtid-check [COMMAND] [OPTIONS] SERVER

Verifies GTID replication across a MySQL, Percona Server, Percona XtraDB Cluster or MariaDB
topology, explains what is wrong, and prints the statements that fix it.

Commands:
  check      (default) Check every server of the topology: GTID settings, replication threads,
             errors and lag, errant transactions, transactions a source purged that a replica
             still needs, duplicate server_id / server_uuid, auto-positioning.
  diagnose   Explain SERVER in detail: its GTID sets, every channel and applier worker, how it
             compares with its source, and every problem with the reasons and the fixes.
  fix        Print the fixes for the problems found. With --execute, run the ones that can be
             run safely as SQL, one at a time, after asking (see --yes, --allow-inject-empty).

SERVER is any server of the topology, one of:
  h=host,P=3306,u=user        a Percona Toolkit DSN (keys: h P u p S F A)
  alias=host:port, host:port  as in the inventory file
  alias                       a node of --inventory
pt-gtid-check follows its replication sources up to the top of the topology, then finds every
server below: replicas (see --recursion-method), Galera / PXC peers, Aurora instances, and the
nodes of --inventory and --replicas that replicate from them. Every server is reached with
SERVER's user and password.

Topology:
  --inventory FILE          Nodes to consider, one per line: alias=host:port, host:port, or a DSN
  --replicas LIST           More nodes, comma-separated: alias=host:port,host:port
  --recursion-method LIST   How to find replicas (default processlist,hosts):
                              processlist  the hosts of the Binlog Dump threads (needs PROCESS)
                              hosts        SHOW REPLICAS, for replicas that set report_host
                              dsn=DSN      the dsn column of table D=db,t=tbl (pt-table-checksum)
                              none         only SERVER, its sources, --inventory and --replicas

Checks:
  --max-lag SECS            Warn about replicas more than SECS behind (default 300, 0 disables)

Fixing:
  --execute                 (fix) Run the fixes that can be run as SQL. Each one is checked again
                            just before it runs, and skipped if the problem changed
  --yes                     Do not ask before each fix
  --allow-inject-empty      Also run fixes that commit empty transactions: injecting errant GTIDs,
                            skipping a failing transaction on a replica (its changes are lost
                            there; check the data with pt-table-checksum). Never on a PXC node
  --max-inject N            Most empty transactions a fix injects for errant transactions
                            (default 1000)

Output:
  --format FORMAT           text (default) or json
  --color WHEN              auto (default), always, never

Connection (defaults for SERVER and every other server):
  -h, --host HOST           -P, --port PORT          -u, --user USER
  -p, --password PASS       -S, --socket FILE        -A, --charset CHARSET
  -F, --defaults-file FILE  Read user, password, host, port and socket from its [client] section
                            (default ~/.my.cnf when it exists)
  --ask-pass                Prompt for the password
  --ssl-mode MODE           disabled, preferred (default), required, verify_identity
  --connect-timeout SECS    Connection timeout (default 5)

  --config FILE[,FILE]      Read these configuration files instead of the defaults (must be first)
  --version                 Show the version and exit
  --help                    Show this help and exit

Configuration files: /etc/percona-toolkit/percona-toolkit.conf,
/etc/percona-toolkit/pt-gtid-check.conf, ~/.percona-toolkit.conf, ~/.pt-gtid-check.conf.

Privileges: REPLICATION CLIENT and PROCESS to check, plus SELECT on performance_schema;
REPLICATION SLAVE (MariaDB: BINLOG MONITOR) to read the oldest binary log on MariaDB; and for
--execute, what the fix needs (REPLICATION_SLAVE_ADMIN, SYSTEM_VARIABLES_ADMIN or SUPER).

Exit status: 0 no problems found (or all fixed); 1 error; 2 problems found (warnings or critical).
`

func newFlagSet(o *options) *flag.FlagSet {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	str := func(p *string, def string, names ...string) {
		for _, n := range names {
			fs.StringVar(p, n, def, "")
		}
	}
	boolean := func(p *bool, names ...string) {
		for _, n := range names {
			fs.BoolVar(p, n, false, "")
		}
	}
	str(&o.inventory, "", "inventory")
	str(&o.replicas, "", "replicas")
	str(&o.recursionMethod, "processlist,hosts", "recursion-method")
	str(&o.format, "text", "format")
	str(&o.color, "auto", "color")
	fs.Int64Var(&o.maxLag, "max-lag", 300, "")
	fs.Uint64Var(&o.maxInject, "max-inject", 1000, "")
	fs.IntVar(&o.connectTimeout, "connect-timeout", 5, "")
	boolean(&o.execute, "execute")
	boolean(&o.yes, "yes")
	boolean(&o.allowInject, "allow-inject-empty")
	boolean(&o.version, "version")
	boolean(&o.help, "help")
	str(&o.host, "", "host", "h")
	str(&o.port, "", "port", "P")
	str(&o.user, "", "user", "u")
	for _, n := range []string{"password", "p"} {
		fs.Func(n, "", func(v string) error { o.password, o.passwordSet = v, true; return nil })
	}
	str(&o.socket, "", "socket", "S")
	str(&o.defaultsFile, "", "defaults-file", "F")
	str(&o.charset, "", "charset", "A")
	str(&o.sslMode, "preferred", "ssl-mode")
	boolean(&o.askPass, "ask-pass")
	return fs
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

var commands = map[string]bool{"check": true, "diagnose": true, "fix": true}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "%s: %s\n", toolName, fmt.Sprintf(format, a...))
		return exitError
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--help", "-help", "help":
			fmt.Fprint(stdout, usageText)
			return exitOK
		case "--version", "-version":
			fmt.Fprintf(stdout, "%s %s (commit %s, built %s, %s)\n", toolName, Version, Commit, Build, runtime.Version())
			return exitOK
		}
	}
	command := "check"
	if len(args) > 0 && commands[args[0]] {
		command, args = args[0], args[1:]
	}
	var o options
	fs := newFlagSet(&o)
	all, err := configArgs(args)
	if err != nil {
		return fail("%s", err)
	}
	positional, err := parseArgs(fs, all)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usageText)
		return exitOK
	}
	if err != nil {
		return fail("%s\nRun %s --help for the options.", argError(err), toolName)
	}
	if len(positional) > 0 && commands[positional[0]] && command == "check" {
		command, positional = positional[0], positional[1:]
	}
	switch {
	case len(positional) == 0:
		return fail("give a SERVER, e.g. %s %s h=10.0.0.1\nRun %s --help for the options.", toolName, command, toolName)
	case len(positional) > 1:
		return fail("give one SERVER; got %d arguments (%s)", len(positional), strings.Join(positional, " "))
	case o.format != "text" && o.format != "json":
		return fail("invalid --format %q (text, json)", o.format)
	case o.color != "auto" && o.color != "always" && o.color != "never":
		return fail("invalid --color %q (auto, always, never)", o.color)
	case o.connectTimeout <= 0 || o.maxLag < 0:
		return fail("--connect-timeout must be more than 0 and --max-lag 0 or more")
	case (o.execute || o.allowInject) && command != "fix":
		return fail("--execute and --allow-inject-empty go with the fix command: %s fix --execute ...", toolName)
	case o.execute && o.format == "json" && !o.yes:
		return fail("--execute with --format json needs --yes (it cannot ask)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	t, err := newTool(ctx, &o, positional[0], stdin, stdout, stderr)
	if err != nil {
		return fail("%s", err)
	}
	defer t.prober.close()
	return t.run(command)
}

type tool struct {
	ctx     context.Context
	o       *options
	in      *bufio.Reader
	out     io.Writer
	stderr  io.Writer
	start   topology.Node
	pool    []topology.Node
	methods topology.Methods
	prober  *liveProber
	matcher *topology.Matcher
	col     colors
	notes   []string
}

func newTool(ctx context.Context, o *options, arg string, stdin io.Reader, stdout, stderr io.Writer) (*tool, error) {
	t := &tool{ctx: ctx, o: o, in: bufio.NewReader(stdin), out: stdout, stderr: stderr, col: newColors(o.color, stdout),
		matcher: topology.NewMatcher(ctx)}
	if o.format == "json" {
		t.col = colors{}
	}
	defaults, err := o.defaults()
	if err != nil {
		return nil, err
	}
	if o.inventory != "" {
		if t.pool, err = loadInventory(o.inventory); err != nil {
			return nil, err
		}
	}
	for _, s := range splitList(o.replicas) {
		n, err := parseSpec(s)
		if err != nil {
			return nil, fmt.Errorf("--replicas: %w", err)
		}
		t.pool = append(t.pool, n)
	}

	base := defaults
	switch {
	case looksLikeDSN(arg):
		d, err := parseDSN(arg)
		if err != nil {
			return nil, err
		}
		d.fill(defaults)
		base = d
		base.Database, base.Table = "", ""
		if t.start, err = dsnNode(arg); err != nil {
			return nil, err
		}
		if d.Host == "" && d.Socket != "" {
			t.start.Alias = d.Socket
		}
	default:
		found := false
		if !strings.ContainsAny(arg, "=:") {
			for _, n := range t.pool {
				if n.Alias == arg {
					t.start, found = n, true
					break
				}
			}
		}
		if !found {
			if t.start, err = parseSpec(arg); err != nil {
				return nil, err
			}
			if o.inventory != "" && !strings.ContainsAny(arg, "=:") {
				return nil, fmt.Errorf("server %q is not an alias in %s (give alias=host:port or a DSN)", arg, o.inventory)
			}
		}
	}
	if base.DefaultsFile == "" {
		if home, err := os.UserHomeDir(); err == nil {
			if f := filepath.Join(home, ".my.cnf"); fileExists(f) {
				base.DefaultsFile = f
			}
		}
	}
	timeout := time.Duration(o.connectTimeout) * time.Second
	t.prober = &liveProber{base: base, sslMode: o.sslMode, timeout: timeout, dbs: map[string]*sql.DB{}}

	for _, m := range splitList(o.recursionMethod) {
		switch {
		case m == "processlist":
			t.methods.Processlist = true
		case m == "hosts":
			t.methods.Hosts = true
		case m == "none":
			t.methods.None = true
		case strings.HasPrefix(m, "dsn="):
			rest := o.recursionMethod[strings.Index(o.recursionMethod, "dsn=")+4:]
			nodes, err := dsnTable(ctx, rest, base, t.start, o.sslMode, timeout)
			if err != nil {
				return nil, err
			}
			t.methods.Explicit, t.methods.None = nodes, true
			return t, nil
		default:
			return nil, fmt.Errorf("invalid --recursion-method %q (processlist, hosts, dsn=DSN, none)", m)
		}
	}
	return t, nil
}

// result is one run of the checks.
type result struct {
	root     topology.Node
	topo     topology.Topology
	servers  []*gtidcheck.Server
	findings []gtidcheck.Finding
	target   *gtidcheck.Server // the server named on the command line
}

// findRoot follows the replication sources up from the server named on the command line.
func (t *tool) findRoot() (topology.Node, []topology.Node, error) {
	t.notes = nil
	cur := t.start
	var path []topology.Node
	seen := map[string]bool{strings.ToLower(cur.Addr.String()): true}
	for i := 0; i < 20; i++ {
		m, err := t.prober.Probe(t.ctx, cur)
		if err != nil {
			if i == 0 {
				return cur, nil, fmt.Errorf("cannot connect to %s: %w", cur.Label(), err)
			}
			prev := path[len(path)-1]
			t.notes = append(t.notes, fmt.Sprintf("cannot reach %s, the source of %s (%v): starting from %s", cur.Label(), prev.Label(), err, prev.Label()))
			return prev, path[:len(path)-1], nil
		}
		path = append(path, cur)
		if len(m.Sources) == 0 {
			break
		}
		if len(m.Sources) > 1 {
			t.notes = append(t.notes, fmt.Sprintf("%s has %d sources; following %s up (the others are read for comparison)", cur.Label(), len(m.Sources), m.Sources[0]))
		}
		next := topology.Node{Alias: m.Sources[0].String(), Addr: m.Sources[0]}
		key := strings.ToLower(next.Addr.String())
		if seen[key] {
			break // circular replication
		}
		seen[key] = true
		cur = next
	}
	root := path[len(path)-1]
	return root, path[:len(path)-1], nil
}

// collect resolves the topology and reads the state of every server, then analyzes it.
func (t *tool) collect() (*result, error) {
	root, below, err := t.findRoot()
	if err != nil {
		return nil, err
	}
	pool := append([]topology.Node{}, t.pool...)
	pool = append(pool, below...)
	if !strings.EqualFold(root.Addr.String(), t.start.Addr.String()) {
		pool = append(pool, t.start)
	}
	var filtered []topology.Node
	for _, n := range pool {
		if !strings.EqualFold(n.Addr.String(), root.Addr.String()) {
			filtered = append(filtered, n)
		}
	}
	topo, err := topology.Resolve(t.ctx, root, filtered, t.methods, t.prober)
	if err != nil {
		return nil, err
	}
	r := &result{root: root, topo: topo}
	for _, m := range topo.Members {
		s := &gtidcheck.Server{Member: m}
		s.State, s.Err = t.read(m.Node)
		r.servers = append(r.servers, s)
	}
	// Sources outside the topology: read them to compare with.
	for _, s := range append([]*gtidcheck.Server{}, r.servers...) {
		for _, c := range s.State.Channels {
			known := false
			for _, o := range r.servers {
				if t.matcher.SameServer(c.Source, o.Member) {
					known = true
					break
				}
			}
			if known {
				continue
			}
			n := topology.Node{Alias: c.Source.String(), Addr: c.Source}
			ext := &gtidcheck.Server{Member: topology.Member{Node: n, Reason: "source of " + s.Label()}, External: true}
			if ext.Meta, ext.Err = t.prober.Probe(t.ctx, n); ext.Err == nil {
				ext.State, ext.Err = t.read(n)
			}
			r.servers = append(r.servers, ext)
		}
	}
	for _, s := range r.servers {
		if strings.EqualFold(s.Addr.String(), t.start.Addr.String()) || (t.start.DSN != "" && s.DSN == t.start.DSN) {
			r.target = s
			break
		}
	}
	for _, s := range r.servers {
		if r.target == nil && !s.External && t.matcher.SameServer(t.start.Addr, s.Member) {
			r.target = s
		}
	}
	refresh := func(s *gtidcheck.Server) (gtidcheck.State, error) { return t.read(s.Node) }
	r.findings = gtidcheck.Analyze(r.servers, topo, gtidcheck.Options{MaxLag: t.o.maxLag, MaxInject: t.o.maxInject,
		Refresh: refresh, Retries: 3, Wait: time.Second, Matcher: t.matcher})
	return r, nil
}

func (t *tool) read(n topology.Node) (gtidcheck.State, error) {
	db, err := t.prober.connect(t.ctx, n)
	if err != nil {
		return gtidcheck.State{}, err
	}
	return gtidcheck.Collect(t.ctx, db)
}

func (t *tool) run(command string) int {
	r, err := t.collect()
	if err != nil {
		return t.fatal(command, err)
	}
	switch command {
	case "diagnose":
		if t.o.format == "json" {
			return t.writeJSON(command, r, nil)
		}
		t.printDiagnose(r)
	case "fix":
		if t.o.execute {
			return t.execute(r)
		}
		if t.o.format == "json" {
			return t.writeJSON(command, r, nil)
		}
		t.printTopology(r)
		t.printFixes(r)
	default:
		if t.o.format == "json" {
			return t.writeJSON(command, r, nil)
		}
		t.printTopology(r)
		t.printFindings(r.findings, false)
		t.printSummary(r, command)
	}
	return exitCode(r.findings)
}

func exitCode(fs []gtidcheck.Finding) int {
	for _, f := range fs {
		if f.Severity > gtidcheck.Info {
			return exitProblems
		}
	}
	return exitOK
}

func (t *tool) fatal(command string, err error) int {
	if t.o.format == "json" {
		rep := jsonReport{Tool: toolName, Version: Version, Command: command, Server: t.start.Label(), Error: err.Error()}
		enc := json.NewEncoder(t.out)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	}
	fmt.Fprintf(t.stderr, "%s: %s\n", toolName, err)
	return exitError
}
