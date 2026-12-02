package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Percona-Lab/pt-gtid-check/topology"
)

// argError rewords a flag package error with Toolkit-style --options.
func argError(err error) string {
	msg := err.Error()
	for _, p := range []string{"flag needs an argument: -", "flag provided but not defined: -"} {
		if strings.HasPrefix(msg, p) {
			name := strings.TrimPrefix(strings.TrimPrefix(msg, p), "-")
			dash := "--"
			if len(name) == 1 {
				dash = "-"
			}
			if strings.HasPrefix(p, "flag needs") {
				return "option " + dash + name + " needs a value"
			}
			return "unknown option " + dash + name
		}
	}
	return strings.Replace(msg, " flag -", " option --", 1)
}

// parseArgs parses options given anywhere on the command line, before or after the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if rest[0] == "--" {
			return append(positional, rest[1:]...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// defaults builds the DSN defaults from the connection options.
func (o *options) defaults() (dsn, error) {
	d := dsn{Host: o.host, Port: o.port, User: o.user, Socket: o.socket, Charset: o.charset, DefaultsFile: o.defaultsFile,
		Password: o.password, passwordSet: o.passwordSet}
	if o.askPass {
		pw, err := askPass("Enter password: ")
		if err != nil {
			return d, err
		}
		d.Password, d.passwordSet = pw, true
	}
	return d, nil
}

// parseSpec parses alias=host:port, host:port or host.
func parseSpec(s string) (topology.Node, error) {
	s = strings.TrimSpace(s)
	alias, hostPort, hasAlias := strings.Cut(s, "=")
	alias, hostPort = strings.TrimSpace(alias), strings.TrimSpace(hostPort)
	if !hasAlias {
		hostPort = alias
	}
	host, port := hostPort, 3306
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return topology.Node{}, fmt.Errorf("invalid port in %q", s)
		}
		host, port = h, n
	}
	if host == "" || alias == "" {
		return topology.Node{}, fmt.Errorf("invalid node %q (expected alias=host:port, host:port or host)", s)
	}
	a := topology.Addr{Host: host, Port: port}
	if !hasAlias {
		alias = a.String()
	}
	return topology.Node{Alias: alias, Addr: a}, nil
}

// dsnNode makes a node from a DSN string.
func dsnNode(s string) (topology.Node, error) {
	d, err := parseDSN(s)
	if err != nil {
		return topology.Node{}, err
	}
	port := 3306
	if d.Port != "" {
		if port, err = strconv.Atoi(d.Port); err != nil {
			return topology.Node{}, fmt.Errorf("invalid port in DSN %q", s)
		}
	}
	a := topology.Addr{Host: orStr(d.Host, "localhost"), Port: port}
	return topology.Node{Alias: a.String(), Addr: a, DSN: s}, nil
}

func parseNode(s string) (topology.Node, error) {
	if looksLikeDSN(s) {
		return dsnNode(s)
	}
	return parseSpec(s)
}

func loadInventory(path string) ([]topology.Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	var nodes []topology.Node
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, err := parseNode(line)
		if err != nil {
			return nil, fmt.Errorf("inventory %s line %d: %w", path, i+1, err)
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// liveProber connects to the servers with the primary's credentials (or a node's own DSN).
type liveProber struct {
	base    dsn
	sslMode string
	timeout time.Duration
	dbs     map[string]*sql.DB
}

func (p *liveProber) connect(ctx context.Context, n topology.Node) (*sql.DB, error) {
	key := "addr:" + strings.ToLower(n.Addr.String())
	if n.DSN != "" {
		key = "dsn:" + n.DSN
	}
	if db, ok := p.dbs[key]; ok {
		return db, nil
	}
	d := dsn{Host: n.Addr.Host, Port: strconv.Itoa(n.Addr.Port)}
	if n.DSN != "" {
		var err error
		if d, err = parseDSN(n.DSN); err != nil {
			return nil, err
		}
	}
	d.fill(p.base)
	db, err := d.open(p.sslMode, p.timeout)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, p.timeout+time.Second)
	defer cancel()
	if err := db.PingContext(pctx); err != nil {
		db.Close()
		return nil, err
	}
	p.dbs[key] = db
	return db, nil
}

func (p *liveProber) Probe(ctx context.Context, n topology.Node) (topology.Meta, error) {
	db, err := p.connect(ctx, n)
	if err != nil {
		return topology.Meta{}, err
	}
	return topology.Probe(ctx, db)
}

func (p *liveProber) close() {
	for _, db := range p.dbs {
		db.Close()
	}
}

// dsnTable reads the replicas from a DSN table: SELECT dsn FROM db.tbl ORDER BY id.
func dsnTable(ctx context.Context, s string, base dsn, primary topology.Node, sslMode string, timeout time.Duration) ([]topology.Node, error) {
	d, err := parseDSN(s)
	if err != nil {
		return nil, fmt.Errorf("--recursion-method dsn=: %w", err)
	}
	if d.Database == "" || d.Table == "" {
		return nil, fmt.Errorf("--recursion-method dsn= needs D= and t=, e.g. dsn=D=percona,t=dsns")
	}
	d.fill(base)
	if d.Host == "" && d.Socket == "" {
		d.Host, d.Port = primary.Addr.Host, strconv.Itoa(primary.Addr.Port)
	}
	db, err := d.open(sslMode, timeout)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	q := "SELECT dsn FROM " + quoteName(d.Database) + "." + quoteName(d.Table) + " ORDER BY id"
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("read the DSN table: %w", err)
	}
	defer rows.Close()
	var nodes []topology.Node
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		n, err := dsnNode(s)
		if err != nil {
			return nil, fmt.Errorf("DSN table: %w", err)
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func quoteName(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

type colors struct {
	reset, bold, dim, red, green, yellow, boldRed, boldGreen, boldYellow, boldCyan string
}

func newColors(mode string, w io.Writer) colors {
	on := mode == "always"
	if mode == "auto" {
		f, ok := w.(*os.File)
		if ok {
			st, err := f.Stat()
			on = err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == ""
		}
	}
	if !on {
		return colors{}
	}
	return colors{reset: "\033[0m", bold: "\033[1m", dim: "\033[2m", red: "\033[91m", green: "\033[92m", yellow: "\033[93m",
		boldRed: "\033[1;91m", boldGreen: "\033[1;92m", boldYellow: "\033[1;93m", boldCyan: "\033[1;96m"}
}
