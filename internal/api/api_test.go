package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lsariol/tide/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var (
	vistaToken = strings.Repeat("v", 40)
	sonarToken = strings.Repeat("s", 40)
)

func tokens(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func newTestServer(t *testing.T, available bool) *Server {
	t.Helper()
	s, err := New(Options{
		Getenv:    tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken, "SHARED_TIDE_SONAR_TOKEN": sonarToken}),
		Available: func() bool { return available },
		Version:   "v0.0.0-test",
		Now:       func() time.Time { return time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(s http.Handler, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var b ErrorBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("not an error body: %s", w.Body)
	}
	return b.Error.Code
}

func TestCredentials(t *testing.T) {
	if _, err := New(Options{Getenv: tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": "short"})}); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("short token: %v", err)
	}
	if _, err := New(Options{Getenv: tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken, "SHARED_TIDE_SONAR_TOKEN": vistaToken})}); err == nil {
		t.Fatal("shared token accepted")
	}
	s, err := New(Options{Getenv: tokens(nil)})
	if err != nil || len(s.Consumers()) != 0 {
		t.Fatalf("no tokens: %v", err)
	}
}

func TestAuthorization(t *testing.T) {
	s := newTestServer(t, true)
	cases := []struct {
		path, token string
		status      int
		code        string
	}{
		{"/v1/overview", "", 401, "unauthorized"},
		{"/v1/overview", strings.Repeat("x", 40), 401, "unauthorized"},
		{"/v1/overview", sonarToken, 403, "forbidden"},
		{"/v1/visitors/0123456789abcdef0123456789abcdef", sonarToken, 403, "forbidden"},
		{"/v1/sessions", sonarToken, 403, "forbidden"},
		{"/v1/overview?nope=1", vistaToken, 400, "unknown_parameter"},
		{"/v1/overview?from=yesterday", vistaToken, 400, "invalid_range"},
		{"/v1/overview?from=2026-03-09T00:00:00Z&to=2026-03-01T00:00:00Z", vistaToken, 400, "invalid_range"},
		{"/v1/overview?from=2025-01-01T00:00:00Z&to=2026-03-01T00:00:00Z", vistaToken, 400, "invalid_range"},
		{"/v1/overview?bucket=hour&from=2026-01-01T00:00:00Z", vistaToken, 400, "invalid_parameter"},
		{"/v1/overview?bucket=week", vistaToken, 400, "invalid_parameter"},
		{"/v1/overview?host=a&host=b", vistaToken, 400, "invalid_parameter"},
		{"/v1/overview?host=bad%20host", vistaToken, 400, "invalid_parameter"},
		{"/v1/events?limit=501", vistaToken, 400, "invalid_parameter"},
		{"/v1/events?limit=0", vistaToken, 400, "invalid_parameter"},
		{"/v1/events?kind=page", vistaToken, 400, "invalid_parameter"},
		{"/v1/events?visitor=203.0.113.7", vistaToken, 400, "invalid_parameter"},
		{"/v1/events?cursor=" + strings.Repeat("c", 600), vistaToken, 400, "invalid_cursor"},
		{"/v1/nothing", vistaToken, 404, "not_found"},
	}
	for _, c := range cases {
		w := get(s, c.path, c.token)
		if w.Code != c.status || errCode(t, w) != c.code {
			t.Errorf("%s: %d %s", c.path, w.Code, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", c.path, w.Header().Get("Cache-Control"))
		}
		if strings.Contains(w.Body.String(), vistaToken) || strings.Contains(w.Body.String(), sonarToken) {
			t.Errorf("%s: the answer repeats a token", c.path)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/overview", nil)
	req.Header.Set("Authorization", "Bearer "+vistaToken)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 405 {
		t.Fatalf("POST: %d", w.Code)
	}
}

func TestUnavailableWhileStarting(t *testing.T) {
	s := newTestServer(t, false)
	w := get(s, "/v1/overview", vistaToken)
	if w.Code != 503 || errCode(t, w) != "unavailable" || w.Header().Get("Retry-After") == "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// Authentication still comes first.
	if w := get(s, "/v1/overview", ""); w.Code != 401 {
		t.Fatalf("unauthenticated while starting: %d", w.Code)
	}
	w = get(s, "/healthz", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"v0.0.0-test"`) {
		t.Fatalf("healthz: %d %s", w.Code, w.Body)
	}
	if w := get(s, "/readyz", ""); w.Code != 503 || !strings.Contains(w.Body.String(), `"reason":"starting"`) {
		t.Fatalf("readyz without a database: %d %s", w.Code, w.Body)
	}
}

// Once ready, a database failure is reported as such, not as starting, so the healthcheck keeps passing.
func TestReadinessAfterStart(t *testing.T) {
	for _, c := range []struct {
		err    error
		reason string
	}{
		{errors.New("database: reading as tide_reader: connection refused"), "the database isn't reachable"},
		// An outage while reading the schema version is still an outage, not a schema behind.
		{errors.New("database: reading the schema version: connection refused"), "the database isn't reachable"},
		{fmt.Errorf("%w: it's at version 6, this Tide needs 7", store.ErrSchemaBehind), "the database schema is behind this version"},
	} {
		s, err := New(Options{
			Getenv:    tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken}),
			Available: func() bool { return true },
			Ready:     func(context.Context) error { return c.err },
			Version:   "v0.0.0-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		w := get(s, "/readyz", "")
		var r Readiness
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if w.Code != 503 || r.Status != "not_ready" || r.Reason != c.reason {
			t.Errorf("readyz after %q: %d %s, want reason %q", c.err, w.Code, w.Body, c.reason)
		}
	}
}

func TestHold(t *testing.T) {
	s, err := New(Options{
		Getenv:    tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken}),
		Available: func() bool { return true },
		Ready:     func(context.Context) error { return nil },
		Hold:      true,
		Version:   "v0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := get(s, "/healthz", ""); w.Code != 200 {
		t.Fatalf("healthz on hold: %d %s", w.Code, w.Body)
	}
	if w := get(s, "/readyz", ""); w.Code != 503 || !strings.Contains(w.Body.String(), `"reason":"on_hold"`) {
		t.Fatalf("readyz on hold: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/v1/overview", "/v1/visitors", "/v1/visitors/0123456789abcdef0123456789abcdef", "/v1/sessions", "/v1/events", "/v1/status", "/v1/openapi.json"} {
		w := get(s, p, vistaToken)
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"code":"on_hold"`) || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s on hold: %d %s", p, w.Code, w.Body)
		}
	}
	if w := get(s, "/v1/overview", ""); w.Code != 401 {
		t.Fatalf("an unauthenticated request on hold: %d %s", w.Code, w.Body)
	}
}

func TestOpenAPIGolden(t *testing.T) {
	s := newTestServer(t, true)
	w := get(s, "/v1/openapi.json", sonarToken)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi %v", doc["openapi"])
	}
	paths := doc["paths"].(map[string]any)
	for _, p := range []string{"/v1/status", "/v1/overview", "/v1/visitors/{id}", "/v1/sessions/{id}", "/v1/events", "/v1/security"} {
		if paths[p] == nil {
			t.Errorf("missing %s", p)
		}
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, w.Body.Bytes(), "", "  ")
	golden := filepath.Join("testdata", "v1", "openapi.json")
	if *update {
		_ = os.MkdirAll(filepath.Dir(golden), 0o755)
		if err := os.WriteFile(golden, pretty.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/api -run OpenAPI -update)", err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(pretty.Bytes())) {
		t.Fatal("the OpenAPI document changed: review it, then run go test ./internal/api -run OpenAPI -update")
	}
}
