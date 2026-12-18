package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/lsariol/tide/internal/config"
)

func TestCheckHealth(t *testing.T) {
	answer := func(code int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	cases := []struct {
		name string
		base string
		ok   bool
	}{
		{"ready", answer(200, `{"status":"ready"}`), true},
		{"starting: migrations not finished", answer(503, `{"status":"not_ready","reason":"starting"}`), false},
		{"ready before, database down now", answer(503, `{"status":"not_ready","reason":"the database isn't reachable or its schema is behind"}`), true},
		{"on hold for a restore", answer(503, `{"status":"not_ready","reason":"on_hold"}`), true},
		{"not Tide", answer(503, `<html>`), false},
		{"no server", "http://127.0.0.1:1", false},
	}
	for _, c := range cases {
		if err := checkHealth(c.base); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestOwnHostsCoverEverySparkHost(t *testing.T) {
	cfg, err := config.Parse([]byte(`
version: 1
projects:
  - id: site
    hosts: [www.example.com, Example.com]
  - id: app
    hosts: [app.example.com]
exclusions:
  hosts: [admin.example.com]
cloudflare:
  account_id: acct
  zones: [{tag: z, hosts: [www.example.com, status.example.com]}]
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"admin.example.com", "app.example.com", "example.com", "status.example.com"}
	if got := ownHosts(&cfg); !slices.Equal(got, want) {
		t.Errorf("own hosts %v, want %v", got, want)
	}
}
