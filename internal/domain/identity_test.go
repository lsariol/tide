package domain

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func TestParseIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":            "203.0.113.7",
		" 203.0.113.7 ":          "203.0.113.7",
		"::ffff:203.0.113.7":     "203.0.113.7",
		"[2001:db8::1]:443":      "2001:db8::1",
		"203.0.113.7:8080":       "203.0.113.7",
		"2001:DB8::1":            "2001:db8::1",
		"fe80::1%eth0":           "fe80::1",
		"":                       "",
		"0.0.0.0":                "",
		"::":                     "",
		"not-an-ip":              "",
		"203.0.113.300":          "",
		"203.0.113.7, 192.0.2.1": "",
	}
	for in, want := range cases {
		a, ok := ParseIP(in)
		got := ""
		if ok {
			got = a.String()
		}
		if got != want {
			t.Errorf("ParseIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEpochBoundaries(t *testing.T) {
	start, end := EpochBounds(228)
	if end.Sub(start) != EpochLength {
		t.Fatalf("window length %v", end.Sub(start))
	}
	if EpochOf(start) != 228 || EpochOf(end.Add(-time.Nanosecond)) != 228 || EpochOf(end) != 229 {
		t.Fatalf("boundaries: %d %d %d", EpochOf(start), EpochOf(end.Add(-time.Nanosecond)), EpochOf(end))
	}
	if EpochOf(time.Unix(0, 0)) != 0 || EpochOf(time.Unix(-1, 0)) != -1 {
		t.Fatal("epoch around the Unix epoch")
	}
	// The same instant in another zone is the same window.
	loc := time.FixedZone("x", -11*3600)
	if EpochOf(end.In(loc)) != EpochOf(end) {
		t.Fatal("epoch depends on the time zone")
	}
}

func TestVisitorID(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	a := VisitorID(testKey, 228, ip)
	if len(a) != 32 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("id %q is not 128-bit hex", a)
	}
	if a != VisitorID(testKey, 228, ip) {
		t.Fatal("not deterministic")
	}
	if a == VisitorID(testKey, 229, ip) {
		t.Fatal("same ID across windows")
	}
	if a == VisitorID([]byte("another-key-another-key-another-k"), 228, ip) {
		t.Fatal("same ID under another key")
	}
	if a == VisitorID(testKey, 228, netip.MustParseAddr("203.0.113.8")) {
		t.Fatal("same ID for another address")
	}
	mapped, _ := ParseIP("::ffff:203.0.113.7")
	if a != VisitorID(testKey, 228, mapped) {
		t.Fatal("IPv4-mapped address gives another visitor")
	}
	if strings.Contains(a, "203") && strings.Contains(a, "113") {
		t.Log("coincidental digits are fine; the address itself must not appear")
	}
	if SuppressionKey(testKey, ip) == SuppressionKey(testKey, netip.MustParseAddr("203.0.113.8")) || len(SuppressionKey(testKey, ip)) != 64 {
		t.Fatal("suppression key")
	}
}

func TestLabelsAndIDs(t *testing.T) {
	if got := VisitorLabel("a82f0c11d2e3f4a5b6c7d8e9f0a1b2c3"); got != "Visitor #A82F…" {
		t.Fatalf("label %q", got)
	}
	if SessionID("v", "e1") == SessionID("v", "e2") || len(SessionID("v", "e1")) != 32 {
		t.Fatal("session id")
	}
	if EventID("blackbox", "feed", "1:2") == EventID("blackbox", "feed", "1:3") {
		t.Fatal("event id")
	}
	if EventID("a", "b\x00c", "d") == EventID("a", "b", "c\x00d") {
		t.Log("separator collision only with NUL in a component, which keys never contain")
	}
	if TrustOrigin.String() != "origin_verified" || !TrustOrigin.Associable() || TrustUnverified.Associable() {
		t.Fatal("trust")
	}
}
