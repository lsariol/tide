package domain

import (
	"testing"
	"time"
)

var rules = SessionRules{Inactivity: 15 * time.Minute, Extension: 60 * time.Minute}

func at(base time.Time, d time.Duration, host, path string) SessionEvent {
	return SessionEvent{Time: base.Add(d), Host: host, Path: path}
}

func TestContinuesBoundaries(t *testing.T) {
	base := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	home := at(base, 0, "www.example.com", "/")
	cases := []struct {
		name string
		next SessionEvent
		want Continuation
	}{
		{"exactly 15m", at(base, 15*time.Minute, "www.example.org", "/x"), ContinueInactivity},
		{"15m and 1ns, no evidence", at(base, 15*time.Minute+time.Nanosecond, "www.example.org", "/x"), NewSession},
		{"same page at 60m", at(base, 60*time.Minute, "www.example.com", "/"), ContinueSamePage},
		{"same page after 60m", at(base, 60*time.Minute+time.Nanosecond, "www.example.com", "/"), NewSession},
		{"other page same host", at(base, 30*time.Minute, "www.example.com", "/about"), NewSession},
		{"referrer from the page", SessionEvent{Time: base.Add(40 * time.Minute), Host: "www.example.org", Path: "/", RefHost: "www.example.com", RefPath: "/"}, ContinueReferrer},
		{"referrer host only", SessionEvent{Time: base.Add(40 * time.Minute), Host: "www.example.org", Path: "/", RefHost: "www.example.com"}, ContinueReferrer},
		{"referrer from another page", SessionEvent{Time: base.Add(40 * time.Minute), Host: "www.example.org", Path: "/", RefHost: "www.example.com", RefPath: "/elsewhere"}, NewSession},
		{"referrer from another host", SessionEvent{Time: base.Add(40 * time.Minute), Host: "www.example.org", Path: "/", RefHost: "search.example.net"}, NewSession},
	}
	for _, c := range cases {
		if got := rules.Continues(home, home, c.next); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestContinuesAcrossWindow(t *testing.T) {
	_, end := EpochBounds(228)
	prev := SessionEvent{Time: end.Add(-time.Minute), Host: "h", Path: "/"}
	next := SessionEvent{Time: end.Add(time.Minute), Host: "h", Path: "/"}
	if rules.Continues(prev, prev, next) != NewSession {
		t.Fatal("a session crossed a visitor window")
	}
}

func TestSplitJourney(t *testing.T) {
	base := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	m := time.Minute
	evs := []SessionEvent{
		at(base, 0, "personal.example.com", "/"),
		at(base, 3*m, "personal.example.com", "/about"),
		{Time: base.Add(9 * m), Host: "www.example.com", Path: "/", RefHost: "personal.example.com", RefPath: "/about"},
		at(base, 11*m, "auth.example.com", ""), // an Access decision: meaningful, no path
		at(base, 13*m, "status.example.com", "/"),
		at(base, 33*m, "status.example.com", "/"), // 20m later, same page: extended
		at(base, 120*m, "personal.example.com", "/"),
	}
	groups := rules.Split(evs)
	if len(groups) != 2 || len(groups[0]) != 6 || len(groups[1]) != 1 {
		t.Fatalf("groups: %d %v", len(groups), lens(groups))
	}
}

func TestSplitUsesLastPage(t *testing.T) {
	base := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	m := time.Minute
	evs := []SessionEvent{
		at(base, 0, "www.example.com", "/docs"),
		at(base, 5*m, "www.example.com", ""), // a custom event carries no path
		at(base, 40*m, "www.example.com", "/docs"),
	}
	if g := rules.Split(evs); len(g) != 1 {
		t.Fatalf("same-page extension through a pathless event: %v", lens(g))
	}
	if g := rules.Split(nil); len(g) != 0 {
		t.Fatal("empty split")
	}
}

func TestLess(t *testing.T) {
	ts := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	if !Less(SessionEvent{Time: ts, Seq: 1}, SessionEvent{Time: ts, Seq: 2}) || Less(SessionEvent{Time: ts.Add(1)}, SessionEvent{Time: ts, Seq: 9}) {
		t.Fatal("order")
	}
}

func lens(g [][]SessionEvent) []int {
	var out []int
	for _, x := range g {
		out = append(out, len(x))
	}
	return out
}
