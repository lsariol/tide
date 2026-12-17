package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const token = "cf-token-0123456789-0123456789-0123"

func server(t *testing.T, h http.HandlerFunc) *API {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(srv.URL, token)
}

func TestAccessRequests(t *testing.T) {
	var seen []string
	api := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != http.MethodGet {
			w.WriteHeader(401)
			return
		}
		seen = append(seen, r.URL.RawQuery)
		if r.URL.Path != "/accounts/acct-1/access/logs/access_requests" {
			w.WriteHeader(404)
			return
		}
		if r.URL.Query().Get("page") == "1" {
			_, _ = w.Write(fixture(t, "access-page-1.json"))
			return
		}
		_, _ = w.Write(fixture(t, "access-empty.json"))
	})
	since := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	evs, err := api.AccessRequests(context.Background(), "acct-1", since, since.Add(time.Hour), 1, 2)
	if err != nil || len(evs) != 2 {
		t.Fatalf("%d events, %v", len(evs), err)
	}
	if evs[0].Allowed || evs[0].IPAddress != "203.0.113.7" || evs[1].AppDomain != "admin.example.com/panel" {
		t.Fatalf("events %+v", evs)
	}
	q := seen[0]
	for _, want := range []string{"direction=asc", "page=1", "per_page=2", "since=2026-03-02T12%3A00%3A00Z", "until=2026-03-02T13%3A00%3A00Z"} {
		if !strings.Contains(q, want) {
			t.Errorf("query %q lacks %s", q, want)
		}
	}
	evs, err = api.AccessRequests(context.Background(), "acct-1", since, since.Add(time.Hour), 2, 2)
	if err != nil || len(evs) != 0 {
		t.Fatalf("page 2: %v", err)
	}
}

func TestAccessEventNeverHoldsEmail(t *testing.T) {
	var env struct{ Result []AccessEvent }
	if err := json.Unmarshal(fixture(t, "access-page-1.json"), &env); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(env.Result)
	if bytes.Contains(b, []byte("visitor@example.net")) {
		t.Fatal("the user's email survived decoding")
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header http.Header
		body   []byte
		check  func(error) bool
	}{
		{"429 with Retry-After", 429, http.Header{"Retry-After": {"30"}}, nil, func(err error) bool {
			var rl *RateLimited
			return errors.As(err, &rl) && rl.RetryAfter == 30*time.Second
		}},
		{"429 without header", 429, nil, nil, func(err error) bool {
			var rl *RateLimited
			return errors.As(err, &rl) && rl.RetryAfter == time.Minute
		}},
		{"403", 403, nil, fixture(t, "access-forbidden.json"), func(err error) bool {
			return Inaccessible(err) && strings.Contains(err.Error(), "10000 Authentication error") && strings.Contains(err.Error(), "Cloudflare dashboard")
		}},
		{"500", 500, nil, []byte("upstream"), func(err error) bool { return !Inaccessible(err) && strings.Contains(err.Error(), "500") }},
		{"200 success false", 200, nil, fixture(t, "access-forbidden.json"), func(err error) bool {
			var e *APIError
			return errors.As(err, &e)
		}},
		{"broken JSON", 200, nil, []byte("{"), func(err error) bool { return err != nil }},
	}
	for _, c := range cases {
		api := server(t, func(w http.ResponseWriter, r *http.Request) {
			for k, v := range c.header {
				w.Header()[k] = v
			}
			w.WriteHeader(c.status)
			_, _ = w.Write(c.body)
		})
		_, err := api.AccessRequests(context.Background(), "a", time.Now(), time.Now(), 1, 10)
		if err == nil || !c.check(err) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), token) {
			t.Errorf("%s: the token is in the error", c.name)
		}
	}
}

func TestSecurityEvents(t *testing.T) {
	var body map[string]any
	api := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost {
			w.WriteHeader(404)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = w.Write(fixture(t, "security-events.json"))
	})
	from := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	evs, err := api.SecurityEvents(context.Background(), "zone-1", from, from.Add(time.Hour), 1000)
	if err != nil || len(evs) != 1 {
		t.Fatalf("%v %v", evs, err)
	}
	e := evs[0]
	if e.RayName != "7f6e5d4c3b2a1908" || e.SampleInterval != 10 || e.Host != "www.example.com" || e.EdgeResponseStatus != 403 {
		t.Fatalf("event %+v", e)
	}
	vars := body["variables"].(map[string]any)
	filter := vars["filter"].(map[string]any)
	if vars["zoneTag"] != "zone-1" || filter["datetime_geq"] != "2026-03-02T12:00:00Z" || filter["datetime_lt"] != "2026-03-02T13:00:00Z" || vars["limit"].(float64) != 1000 {
		t.Fatalf("variables %v", vars)
	}
	q := body["query"].(string)
	for _, f := range SecurityFields {
		if !strings.Contains(q, f) {
			t.Errorf("query lacks %s", f)
		}
	}
	if strings.Contains(q, "clientRequestQuery") {
		t.Error("the query asks for the query string")
	}

	api = server(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(fixture(t, "security-error.json")) })
	if _, err := api.SecurityEvents(context.Background(), "zone-1", from, from.Add(time.Hour), 10); err == nil || !strings.Contains(err.Error(), "rayName") {
		t.Fatalf("GraphQL error: %v", err)
	}
	api = server(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"viewer":{"zones":[]}},"errors":null}`))
	})
	if _, err := api.SecurityEvents(context.Background(), "zone-x", from, from.Add(time.Hour), 10); !Inaccessible(err) {
		t.Fatalf("no zone: %v", err)
	}
}

func TestEdgeTraffic(t *testing.T) {
	var body map[string]any
	api := server(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = w.Write(fixture(t, "edge-groups.json"))
	})
	from := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	groups, err := api.EdgeTraffic(context.Background(), "zone-1", from, from.Add(time.Hour), 10000, true)
	if err != nil || len(groups) != 2 {
		t.Fatalf("%v %v", groups, err)
	}
	g := groups[1]
	if !g.Hour.Equal(from) || g.Host != "www.example.com" || g.Status != 404 || g.CacheStatus != "miss" || g.Path != "/missing" ||
		g.Count != 37 || g.Bytes != 91000 || g.SampleInterval != 1 || !strings.Contains(g.UserAgent, "GPTBot") {
		t.Fatalf("group %+v", g)
	}
	vars := body["variables"].(map[string]any)
	filter := vars["filter"].(map[string]any)
	if vars["zoneTag"] != "zone-1" || filter["requestSource"] != "eyeball" || filter["datetime_geq"] != "2026-03-02T12:00:00Z" ||
		filter["datetime_lt"] != "2026-03-02T13:00:00Z" || vars["limit"].(float64) != 10000 {
		t.Fatalf("variables %v", vars)
	}
	q := body["query"].(string)
	for _, f := range []string{"httpRequestsAdaptiveGroups", "count", "sampleInterval", "edgeResponseBytes", "datetimeHour",
		"clientRequestHTTPHost", "userAgent", "edgeResponseStatus", "cacheStatus", "clientRequestPath"} {
		if !strings.Contains(q, f) {
			t.Errorf("query lacks %s", f)
		}
	}
	for _, f := range []string{"clientRefererHost", "botDetectionIds", "clientIP", "clientRequestQuery"} {
		if strings.Contains(q, f) {
			t.Errorf("query asks for %s", f)
		}
	}
	if _, err := api.EdgeTraffic(context.Background(), "zone-1", from, from.Add(time.Hour), 100, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body["query"].(string), "clientRequestPath") {
		t.Error("the query without paths still asks for them")
	}
}
