package gtid

import (
	"reflect"
	"testing"
)

const (
	uA = "3e11fa47-71ca-11e1-9e33-c80aa9429562"
	uB = "8a94f357-aab4-11df-86ab-c80aa9429562"
)

func TestParseSet(t *testing.T) {
	cases := map[string]string{
		"":                                       "",
		uA + ":1-5":                              uA + ":1-5",
		uA + ":1-3:4-5:7":                        uA + ":1-5:7",
		uA + ":7:1-3,\n" + uB + ":2":             uA + ":1-3:7," + uB + ":2",
		uB + ":1," + uA + ":1":                   uA + ":1," + uB + ":1",
		"3E11FA47-71CA-11E1-9E33-C80AA9429562:1": uA + ":1",
		"3e11fa4771ca11e19e33c80aa9429562:1-2":   uA + ":1-2",
		uA + ":1-2," + uA + ":3":                 uA + ":1-3",
		uA + ":1-5:Blue:1-2:red:4":               uA + ":1-5:blue:1-2:red:4",
		uA + ":red:4," + uA + ":1":               uA + ":1:red:4",
		" " + uA + ":1-5 , ":                     uA + ":1-5",
	}
	for in, want := range cases {
		s, err := ParseSet(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := s.String(); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"x:1", uA, uA + ":0", uA + ":5-3", uA + ":1-", uA + "::1", uA + ":1:9bad:2", uA + ":a-b"} {
		if _, err := ParseSet(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestSetOperations(t *testing.T) {
	a := MustParseSet(uA + ":1-10:20-30," + uB + ":1-5")
	b := MustParseSet(uA + ":5-6:10-21:30")
	cases := []struct{ got, want string }{
		{a.Subtract(b).String(), uA + ":1-4:7-9:22-29," + uB + ":1-5"},
		{b.Subtract(a).String(), uA + ":11-19"},
		{a.Union(b).String(), uA + ":1-30," + uB + ":1-5"},
		{a.Subtract(a).String(), ""},
		{a.Without(uB).String(), uA + ":1-10:20-30"},
		{MustParseSet(uA + ":1:t:2").Without(uA).String(), ""},
		{MustParseSet(uA + ":1-3:t:1-3").Subtract(MustParseSet(uA + ":t:2")).String(), uA + ":1-3:t:1:3"},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Errorf("case %d: got %q, want %q", i, c.got, c.want)
		}
	}
	if !a.Contains(MustParseSet(uA+":2-9")) || a.Contains(b) || !a.Contains(Set{}) {
		t.Error("Contains")
	}
	if a.Count() != 26 || (Set{}).Count() != 0 {
		t.Errorf("Count = %d", a.Count())
	}
	if !a.Equal(MustParseSet(uB+":1-5,"+uA+":1-10:20-30")) || a.Equal(b) {
		t.Error("Equal")
	}
	if !reflect.DeepEqual(a.UUIDs(), []string{uA, uB}) {
		t.Errorf("UUIDs = %v", a.UUIDs())
	}
	// The receiver is not changed.
	if a.String() != uA+":1-10:20-30,"+uB+":1-5" {
		t.Errorf("a changed: %s", a)
	}
}

func TestGTIDs(t *testing.T) {
	s := MustParseSet(uA + ":3-4:t:9," + uB + ":1")
	got, all := s.GTIDs(0)
	want := []string{uA + ":3", uA + ":4", uA + ":t:9", uB + ":1"}
	if !all || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v %v", got, all)
	}
	if got, all := s.GTIDs(2); all || len(got) != 2 {
		t.Errorf("limit: got %v %v", got, all)
	}
	if got, all := s.GTIDs(4); !all || len(got) != 4 {
		t.Errorf("exact limit: got %v %v", got, all)
	}
}

func TestParsePos(t *testing.T) {
	p, err := ParsePos("1-2-55, 0-1-100,\n0-3-90")
	if err != nil {
		t.Fatal(err)
	}
	if p.String() != "0-1-100,1-2-55" {
		t.Errorf("got %s", p)
	}
	for _, bad := range []string{"1-2", "a-1-1", "0-1-x", "1-2-3-4"} {
		if _, err := ParsePos(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if p, _ := ParsePos(""); len(p) != 0 {
		t.Error("empty")
	}
}

func TestPosCompare(t *testing.T) {
	replica := MustParsePos("0-1-100,1-5-7,2-9-1")
	source := MustParsePos("0-1-120,1-2-6")
	if got := replica.Ahead(source); !reflect.DeepEqual(got, []MariaDB{{1, 5, 7}, {2, 9, 1}}) {
		t.Errorf("Ahead = %v", got)
	}
	oldest := MustParsePos("0-1-100,1-2-8,3-1-4")
	if got := replica.Behind(oldest); !reflect.DeepEqual(got, []MariaDB{{1, 2, 8}, {3, 1, 4}}) {
		t.Errorf("Behind = %v", got)
	}
}
