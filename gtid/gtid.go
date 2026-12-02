// Package gtid parses and compares global transaction identifiers: MySQL GTID sets (uuid:1-100, with the tags of
// MySQL 8.3 and later: uuid:tag:1-5) and MariaDB GTID positions (domain-server-sequence).
package gtid

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Interval is a range of transaction numbers, both ends included.
type Interval struct {
	Start, End uint64
}

// Set is a MySQL GTID set: for each source ID (a server UUID, or uuid:tag) the transaction numbers it holds, as
// sorted, non-overlapping, non-adjacent intervals. The zero value is an empty set.
type Set map[string][]Interval

var (
	reUUID = regexp.MustCompile(`^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$`)
	reTag  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
)

// ParseSet parses a GTID set as MySQL prints it (gtid_executed, Retrieved_Gtid_Set, ...): comma-separated groups
// of uuid[:tag]:interval[:interval...], with any white space, including the newlines MySQL puts after the commas.
func ParseSet(s string) (Set, error) {
	set := Set{}
	s = strings.Join(strings.Fields(s), "")
	if s == "" {
		return set, nil
	}
	for _, group := range strings.Split(s, ",") {
		if group == "" {
			continue
		}
		parts := strings.Split(strings.ToLower(group), ":")
		uuid := parts[0]
		if !reUUID.MatchString(uuid) {
			return nil, fmt.Errorf("invalid GTID set %q: bad UUID %q", s, parts[0])
		}
		uuid = normalizeUUID(uuid)
		sid := uuid
		if len(parts) == 1 {
			return nil, fmt.Errorf("invalid GTID set %q: %q has no transaction numbers", s, group)
		}
		for _, p := range parts[1:] {
			if p == "" {
				return nil, fmt.Errorf("invalid GTID set %q: empty element in %q", s, group)
			}
			if p[0] < '0' || p[0] > '9' {
				if !reTag.MatchString(p) {
					return nil, fmt.Errorf("invalid GTID set %q: bad tag %q", s, p)
				}
				sid = uuid + ":" + p
				continue
			}
			iv, err := parseInterval(p)
			if err != nil {
				return nil, fmt.Errorf("invalid GTID set %q: %w", s, err)
			}
			set[sid] = addInterval(set[sid], iv)
		}
	}
	return set, nil
}

// MustParseSet is ParseSet for constants; it panics on a bad set.
func MustParseSet(s string) Set {
	set, err := ParseSet(s)
	if err != nil {
		panic(err)
	}
	return set
}

func normalizeUUID(u string) string {
	if len(u) == 36 {
		return u
	}
	u = strings.ReplaceAll(u, "-", "")
	return u[0:8] + "-" + u[8:12] + "-" + u[12:16] + "-" + u[16:20] + "-" + u[20:32]
}

func parseInterval(p string) (Interval, error) {
	a, b, isRange := strings.Cut(p, "-")
	start, err := strconv.ParseUint(a, 10, 63)
	if err != nil || start == 0 {
		return Interval{}, fmt.Errorf("bad transaction number %q", p)
	}
	end := start
	if isRange {
		if end, err = strconv.ParseUint(b, 10, 63); err != nil || end < start {
			return Interval{}, fmt.Errorf("bad interval %q", p)
		}
	}
	return Interval{start, end}, nil
}

// addInterval inserts iv into sorted intervals, merging overlapping and adjacent ones.
func addInterval(ivs []Interval, iv Interval) []Interval {
	out := make([]Interval, 0, len(ivs)+1)
	i := 0
	for ; i < len(ivs) && ivs[i].End+1 < iv.Start; i++ {
		out = append(out, ivs[i])
	}
	for ; i < len(ivs) && ivs[i].Start <= iv.End+1; i++ {
		if ivs[i].Start < iv.Start {
			iv.Start = ivs[i].Start
		}
		if ivs[i].End > iv.End {
			iv.End = ivs[i].End
		}
	}
	out = append(out, iv)
	return append(out, ivs[i:]...)
}

// subtractIntervals returns a minus b.
func subtractIntervals(a, b []Interval) []Interval {
	var out []Interval
	j := 0
	for _, iv := range a {
		cur := iv
		for j < len(b) && b[j].End < cur.Start {
			j++
		}
		k := j
		empty := false
		for ; k < len(b) && b[k].Start <= cur.End; k++ {
			if b[k].Start > cur.Start {
				out = append(out, Interval{cur.Start, b[k].Start - 1})
			}
			if b[k].End >= cur.End {
				empty = true
				break
			}
			cur.Start = b[k].End + 1
		}
		if !empty {
			out = append(out, cur)
		}
	}
	return out
}

// Clone returns a copy of s.
func (s Set) Clone() Set {
	out := make(Set, len(s))
	for sid, ivs := range s {
		out[sid] = append([]Interval(nil), ivs...)
	}
	return out
}

// Empty tells whether s holds no transactions.
func (s Set) Empty() bool {
	for _, ivs := range s {
		if len(ivs) > 0 {
			return false
		}
	}
	return true
}

// Union returns s ∪ others.
func (s Set) Union(others ...Set) Set {
	out := s.Clone()
	for _, o := range others {
		for sid, ivs := range o {
			for _, iv := range ivs {
				out[sid] = addInterval(out[sid], iv)
			}
		}
	}
	return out
}

// Subtract returns s minus o.
func (s Set) Subtract(o Set) Set {
	out := Set{}
	for sid, ivs := range s {
		if rest := subtractIntervals(ivs, o[sid]); len(rest) > 0 {
			out[sid] = rest
		}
	}
	return out
}

// Contains tells whether every transaction of o is in s.
func (s Set) Contains(o Set) bool { return o.Subtract(s).Empty() }

// Equal tells whether s and o hold the same transactions.
func (s Set) Equal(o Set) bool { return s.Contains(o) && o.Contains(s) }

// Count is the number of transactions in s.
func (s Set) Count() uint64 {
	var n uint64
	for _, ivs := range s {
		for _, iv := range ivs {
			n += iv.End - iv.Start + 1
		}
	}
	return n
}

// Without returns s without the transactions of the given source IDs (server UUIDs; a UUID also removes its
// tagged transactions).
func (s Set) Without(uuids ...string) Set {
	out := Set{}
	for sid, ivs := range s {
		drop := false
		for _, u := range uuids {
			u = strings.ToLower(u)
			if sid == u || strings.HasPrefix(sid, u+":") {
				drop = true
				break
			}
		}
		if !drop && len(ivs) > 0 {
			out[sid] = ivs
		}
	}
	return out
}

// UUIDs returns the server UUIDs in s, sorted.
func (s Set) UUIDs() []string {
	seen := map[string]bool{}
	var out []string
	for sid, ivs := range s {
		u, _, _ := strings.Cut(sid, ":")
		if len(ivs) > 0 && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// GTIDs lists the single transactions of s (uuid:N or uuid:tag:N), sorted, up to limit of them (0: no limit). The
// second result is false when there were more.
func (s Set) GTIDs(limit uint64) ([]string, bool) {
	var out []string
	for _, sid := range s.sids() {
		for _, iv := range s[sid] {
			for n := iv.Start; ; n++ {
				if limit > 0 && uint64(len(out)) >= limit {
					return out, false
				}
				out = append(out, sid+":"+strconv.FormatUint(n, 10))
				if n == iv.End {
					break
				}
			}
		}
	}
	return out, true
}

// sids returns the source IDs, sorted by UUID with the untagged one before the tags.
func (s Set) sids() []string {
	var out []string
	for sid, ivs := range s {
		if len(ivs) > 0 {
			out = append(out, sid)
		}
	}
	sort.Strings(out)
	return out
}

// String prints s as MySQL does, without the newlines: uuid:1-5:7:tag:1-3,uuid2:1-9.
func (s Set) String() string {
	var groups []string
	var cur string
	var b strings.Builder
	for _, sid := range s.sids() {
		uuid, tag, _ := strings.Cut(sid, ":")
		if uuid != cur {
			if cur != "" {
				groups = append(groups, b.String())
				b.Reset()
			}
			cur = uuid
			b.WriteString(uuid)
		}
		if tag != "" {
			b.WriteString(":" + tag)
		}
		for _, iv := range s[sid] {
			b.WriteString(":" + strconv.FormatUint(iv.Start, 10))
			if iv.End != iv.Start {
				b.WriteString("-" + strconv.FormatUint(iv.End, 10))
			}
		}
	}
	if cur != "" {
		groups = append(groups, b.String())
	}
	return strings.Join(groups, ",")
}

// MariaDB is one MariaDB GTID: domain-server-sequence.
type MariaDB struct {
	Domain, Server uint32
	Seq            uint64
}

func (g MariaDB) String() string { return fmt.Sprintf("%d-%d-%d", g.Domain, g.Server, g.Seq) }

// Pos is a MariaDB GTID position (gtid_binlog_pos, gtid_slave_pos, ...): the last GTID of each replication
// domain. It is keyed by domain.
type Pos map[uint32]MariaDB

// ParseList parses a comma-separated list of MariaDB GTIDs, such as gtid_binlog_state, which can hold several
// GTIDs of one domain (one per server ID).
func ParseList(s string) ([]MariaDB, error) {
	var out []MariaDB
	s = strings.Join(strings.Fields(s), "")
	for _, g := range strings.Split(s, ",") {
		if g == "" {
			continue
		}
		f := strings.Split(g, "-")
		if len(f) != 3 {
			return nil, fmt.Errorf("invalid MariaDB GTID %q", g)
		}
		d, err1 := strconv.ParseUint(f[0], 10, 32)
		sv, err2 := strconv.ParseUint(f[1], 10, 32)
		seq, err3 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, fmt.Errorf("invalid MariaDB GTID %q", g)
		}
		out = append(out, MariaDB{uint32(d), uint32(sv), seq})
	}
	return out, nil
}

// ParsePos parses a MariaDB GTID position, e.g. 0-1-100,1-2-55. When a domain appears more than once (as in
// gtid_binlog_state), the GTID with the highest sequence number is kept.
func ParsePos(s string) (Pos, error) {
	list, err := ParseList(s)
	if err != nil {
		return nil, err
	}
	p := Pos{}
	for _, g := range list {
		if old, ok := p[g.Domain]; !ok || g.Seq >= old.Seq {
			p[g.Domain] = g
		}
	}
	return p, nil
}

// MustParsePos is ParsePos for constants; it panics on a bad position.
func MustParsePos(s string) Pos {
	p, err := ParsePos(s)
	if err != nil {
		panic(err)
	}
	return p
}

// Domains returns the domains of p, sorted.
func (p Pos) Domains() []uint32 {
	var out []uint32
	for d := range p {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (p Pos) String() string {
	var parts []string
	for _, d := range p.Domains() {
		parts = append(parts, p[d].String())
	}
	return strings.Join(parts, ",")
}

// Ahead lists the GTIDs of p that are beyond o: a domain o does not have, or a higher sequence number in a domain.
// For a replica position p and its source's binlog position o, they are transactions the source never wrote.
func (p Pos) Ahead(o Pos) []MariaDB {
	var out []MariaDB
	for _, d := range p.Domains() {
		g := p[d]
		if og, ok := o[d]; !ok || g.Seq > og.Seq {
			out = append(out, g)
		}
	}
	return out
}

// Behind lists, for each domain of need, the GTID of p that is older than need's (or missing). For a replica
// position p and the Gtid_list of the source's oldest binary log (need), they are domains whose next events the
// source no longer has.
func (p Pos) Behind(need Pos) []MariaDB {
	var out []MariaDB
	for _, d := range need.Domains() {
		ng := need[d]
		if g, ok := p[d]; !ok || g.Seq < ng.Seq {
			out = append(out, ng)
		}
	}
	return out
}
