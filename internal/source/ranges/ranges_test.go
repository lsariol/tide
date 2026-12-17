package ranges

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	got, err := Parse([]byte(`{"creationTime":"2026-12-01T00:00:00","synctoken":"1","prefixes":[
		{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"},{"ipv4Prefix":"192.0.2.0/24"},
		{"ipv4Prefix":"0.0.0.0/0"},{"ipv4Prefix":"bad"},{"ipv4Prefix":"198.51.100.7/24"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Errorf("%d: %s, want %s", i, got[i], w)
		}
	}
	for _, bad := range []string{`{}`, `{"prefixes":[]}`, `[`, `{"prefixes":[{"ipv4Prefix":"0.0.0.0/1"}]}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.json":
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`))
		case "/big.json":
			_, _ = w.Write([]byte(`{"prefixes":[` + strings.Repeat(`{"ipv4Prefix":"192.0.2.0/24"},`, 80000) + `{}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := New()
	if _, err := c.Fetch(context.Background(), srv.URL+"/ok.json"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http fetched: %v", err)
	}
	c.AllowHTTP = true
	if got, err := c.Fetch(context.Background(), srv.URL+"/ok.json"); err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := c.Fetch(context.Background(), srv.URL+"/missing.json"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
	if _, err := c.Fetch(context.Background(), srv.URL+"/big.json"); err == nil {
		t.Fatal("an oversized list was accepted")
	}
}
