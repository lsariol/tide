package domain

import (
	"testing"
	"time"
)

func TestHostOwnersAt(t *testing.T) {
	moved := time.Date(2026, 3, 2, 12, 30, 0, 0, time.UTC)
	owners := HostOwners{
		"example.com":     {{Project: "a", Analytics: AnalyticsAudience}, {Since: &moved, Project: "b", Analytics: AnalyticsOperational}},
		"www.example.org": {{Project: "c", Analytics: AnalyticsAudience}},
	}
	for _, c := range []struct {
		host string
		at   time.Time
		want string
	}{
		{"example.com", moved.Add(-time.Hour), "a"},
		{"example.com", moved, "b"},
		{"www.example.com", moved.Add(time.Hour), "b"}, // through the bare host
		{"www.example.org", moved, "c"},
		{"example.org", moved, ""}, // never the other way round
		{"other.example.com", moved, ""},
	} {
		o, ok := owners.At(c.host, c.at)
		if o.Project != c.want || ok != (c.want != "") {
			t.Errorf("%s at %s: %q %v, want %q", c.host, c.at.Format(time.Kitchen), o.Project, ok, c.want)
		}
	}
	if o, _ := owners.At("example.com", moved); !o.Operational() {
		t.Error("b is operational only")
	}
	spans, until := owners.Spans("www.example.com")
	if len(spans) != 2 || until[0] == nil || !until[0].Equal(moved) || until[1] != nil {
		t.Errorf("spans: %+v until %v", spans, until)
	}
}

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{
		"WWW.Example.com.": "www.example.com", " plop.mobasity.com ": "plop.mobasity.com",
		"localhost": "", "10.0.0.1": "", "bad_host.example.com": "", "-x.example.com": "", "example.com/path": "", "": "",
	} {
		got, ok := HostName(in)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}
}
