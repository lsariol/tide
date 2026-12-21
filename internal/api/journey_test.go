package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/testdb"
	"github.com/lsariol/tide/internal/testjourney"
)

// journeySources are the journey deployment's sources, as serve describes them.
var journeySources = []analytics.SourceInfo{
	{Source: domain.SourceBlackbox, Partition: "feed", Capability: "full_within_scope", PollInterval: 5 * time.Second,
		Note: "origin requests and events the services log, within Blackbox's retention"},
	{Source: domain.SourceAccess, Partition: "account", Capability: "observed", PollInterval: time.Minute,
		Note: "Access sign-in decisions; Cloudflare doesn't state this log's retention"},
	{Source: domain.SourceSecurity, Partition: "zone-test", Capability: "sampled", PollInterval: time.Minute,
		Note: "sampled security actions: each stands for sample_interval events"},
	{Source: domain.SourceEdge, Partition: "zone-test", Capability: "estimated", PollInterval: 15 * time.Minute,
		Note: "every request Cloudflare served, estimated from samples; kept apart from origin counts"},
	{Source: ingest.SourceVerification, Partition: "openai-gptbot", Capability: analytics.CapabilityReference, PollInterval: 24 * time.Hour,
		Auxiliary: true, Note: "published addresses of OpenAI"},
	{Source: ingest.SourceVerification, Partition: "anthropic", Capability: analytics.CapabilityReference, PollInterval: 24 * time.Hour,
		Auxiliary: true, Note: "published addresses of Anthropic"},
	{Source: ingest.SourceSonar, Partition: ingest.MetadataPartition, Capability: analytics.CapabilityReference, PollInterval: 5 * time.Minute,
		Auxiliary: true, Note: "project hostnames and analytics policies, from each service's labels"},
}

type journeyAPI struct {
	srv *Server
	l   *testjourney.Loaded
	reg *health.Registry
}

func newJourneyAPI(t *testing.T) *journeyAPI {
	t.Helper()
	return newJourneyAPIWith(t, nil)
}

// newJourneyAPIWith serves the journey with an engine that tune adjusts, when it isn't nil.
func newJourneyAPIWith(t *testing.T, tune func(*analytics.Engine)) *journeyAPI {
	t.Helper()
	l := testjourney.Load(t)
	reg := health.New(testdb.JourneyNow.Add(-2 * time.Hour))
	reg.SetLeader(true, "")
	now := func() time.Time { return testdb.JourneyNow }
	engine := &analytics.Engine{DB: l.DB.Store.Read, Now: now, Sources: journeySources}
	if tune != nil {
		tune(engine)
	}
	srv, err := New(Options{
		Engine: engine, Health: reg, Storage: config.Default().Storage, Version: "v0.0.0", Now: now, Verify: true,
		Getenv:    tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken, "SHARED_TIDE_SONAR_TOKEN": sonarToken}),
		Ready:     l.DB.Store.Ready,
		Available: func() bool { return true },
		Audit: func(ctx context.Context, consumer, action, subject string) error {
			_, err := l.DB.Store.Write.Exec(ctx, `INSERT INTO tide.access_audit (consumer, action, subject) VALUES ($1, $2, $3)`, consumer, action, subject)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &journeyAPI{srv: srv, l: l, reg: reg}
}

func (j *journeyAPI) get(t *testing.T, path, token string) (int, map[string]any, []byte) {
	t.Helper()
	w := get(j.srv, path, token)
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" && strings.HasPrefix(path, "/v1/") {
		t.Errorf("%s: Cache-Control %q", path, cc)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("%s: %v: %s", path, err, w.Body)
	}
	return w.Code, m, w.Body.Bytes()
}

// volatile are the values that differ between runs: sizes, timings and process counters.
var volatile = map[string]any{
	"database_bytes": 9_500_000, "api": map[string]any{"requests": 40, "errors_5xx": 0, "rate_limited": 0, "p50_ms": 2.1, "p95_ms": 7.8},
	"last_batch_ms": 3, "category_bytes": map[string]any{"events": 196608, "observations": 229376, "observation_ips": 57344, "sessions": 73728, "visitors": 65536, "visitor_ips": 57344, "edge_traffic": 49152, "gaps": 32768, "storage_samples": 32768, "access_audit": 24576, "other": 393216},
	"estimated_rows":         map[string]any{"events": 28, "observations": 28, "observation_ips": 27, "sessions": 9, "visitors": 7, "visitor_ips": 7, "edge_traffic": 8, "gaps": 0, "storage_samples": 1, "access_audit": 0, "other": 20},
	"projected_days_to_warn": nil, "projected_days_to_urgent": nil, "created_at": "2026-03-01T00:00:00Z",
}

func scrub(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if rep, ok := volatile[k]; ok && val != nil {
				x[k] = rep
				continue
			}
			x[k] = scrub(val)
		}
	case []any:
		for i := range x {
			x[i] = scrub(x[i])
		}
	}
	return v
}

// golden compares an answer with testdata/v1/<name>.json, rewriting it with -update.
func golden(t *testing.T, name string, status int, body []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.MarshalIndent(map[string]any{"status": status, "body": scrub(v)}, "", "  ")
	path := filepath.Join("testdata", "v1", name+".json")
	if *update {
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (go test ./internal/api -run Journey -update writes it)", err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(out)) {
		t.Errorf("%s changed; review the diff, then rewrite it with -update:\n%s", name, out)
	}
}

const day = "from=2026-03-02T00:00:00Z&to=2026-03-03T00:00:00Z"

var addressParts = []string{"203.0.113.", "2001:db8:", "192.0.2.", "198.51.100.", `"ip"`}

func noAddresses(t *testing.T, name string, body []byte) {
	t.Helper()
	for _, p := range addressParts {
		if bytes.Contains(body, []byte(p)) {
			t.Errorf("%s: the answer holds %q", name, p)
		}
	}
}

func dig(m any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			mm, _ := m.(map[string]any)
			m = mm[k]
		case int:
			a, _ := m.([]any)
			if k >= len(a) {
				return nil
			}
			m = a[k]
		}
	}
	return m
}

func num(m any, path ...any) float64 {
	f, _ := dig(m, path...).(float64)
	return f
}

func TestJourneyAPI(t *testing.T) {
	j := newJourneyAPI(t)
	A, B := testjourney.VisitorOf(testdb.IPA), testjourney.VisitorOf(testdb.IPB)
	var firstSession string
	_ = j.l.DB.Store.Read.QueryRow(context.Background(), `SELECT id FROM tide.sessions WHERE visitor_id = $1 ORDER BY started_at LIMIT 1`, A).Scan(&firstSession)

	cases := []struct {
		name, path, token string
		status            int
		private           bool // may hold addresses
	}{
		{"overview", "/v1/overview?" + day, vistaToken, 200, false},
		{"overview-default-range", "/v1/overview", vistaToken, 200, false},
		{"overview-project", "/v1/overview?project=example-web&" + day, vistaToken, 200, false},
		{"traffic", "/v1/traffic?" + day + "&bucket=hour", vistaToken, 200, false},
		{"projects", "/v1/projects?" + day, vistaToken, 200, false},
		{"project", "/v1/projects/personal-site?" + day, vistaToken, 200, false},
		{"visitors", "/v1/visitors?" + day, vistaToken, 200, false},
		{"visitor", "/v1/visitors/" + A, vistaToken, 200, true},
		{"sessions", "/v1/sessions?" + day, vistaToken, 200, false},
		{"session", "/v1/sessions/" + firstSession, vistaToken, 200, false},
		{"events-auth", "/v1/events?" + day + "&kind=auth&order=asc", vistaToken, 200, false},
		{"referrals", "/v1/referrals?" + day, vistaToken, 200, false},
		{"transitions", "/v1/transitions?" + day, vistaToken, 200, false},
		{"security", "/v1/security?" + day, vistaToken, 200, false},
		{"agents", "/v1/agents?" + day, vistaToken, 200, false},
		{"agent", "/v1/agents/gptbot?" + day, vistaToken, 200, false},
		{"catalog", "/v1/catalog", vistaToken, 200, false},
		{"traffic-automated", "/v1/traffic?" + day + "&bucket=hour&traffic=automated", vistaToken, 200, false},
		{"error-unknown-agent", "/v1/agents/no-such-agent?" + day, vistaToken, 404, false},
		{"error-invalid-traffic", "/v1/traffic?" + day + "&traffic=humans", vistaToken, 400, false},
		{"status", "/v1/status", sonarToken, 200, false},
		{"sources", "/v1/sources", sonarToken, 200, false},
		{"storage", "/v1/storage", sonarToken, 200, false},
		{"error-unauthorized", "/v1/overview", "", 401, false},
		{"error-forbidden", "/v1/visitors/" + B, sonarToken, 403, false},
		{"error-unknown-parameter", "/v1/sessions?host=www.example.com", vistaToken, 400, false},
		{"error-invalid-range", "/v1/overview?from=2026-03-03T00:00:00Z&to=2026-03-02T00:00:00Z", vistaToken, 400, false},
		{"error-invalid-cursor", "/v1/events?cursor=c1.bm90LW91cnM", vistaToken, 400, false},
		{"error-not-found", "/v1/visitors/00000000000000000000000000000000", vistaToken, 404, false},
		{"error-unknown-project", "/v1/overview?project=no-such-project", vistaToken, 404, false},
	}
	bodies := map[string]map[string]any{}
	for _, c := range cases {
		start := time.Now()
		status, m, body := j.get(t, c.path, c.token)
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("%s took %s", c.name, d)
		}
		if status != c.status {
			t.Errorf("%s: %d, want %d: %s", c.name, status, c.status, body)
			continue
		}
		if !c.private {
			noAddresses(t, c.name, body)
		}
		bodies[c.name] = m
		golden(t, c.name, status, body)
	}

	// The journey's exact numbers, for the day.
	o := bodies["overview"]["data"]
	for path, want := range map[string]float64{
		"requests.current": 22, "requests_without_visitor": 1, "requests_excluded": 2, "responses_4xx": 1, "responses_5xx": 1,
		"auth_decisions": 2, "security_events_sampled": 1,
		"traffic_classes.browser": 15, "traffic_classes.automated": 6, "traffic_classes.other": 0, "traffic_classes.unknown": 1,
		// Engagement is browser-like only: GPTBot's pages and the crawlers' sessions aren't in it.
		"engagement.page_views.current": 11, "engagement.unclassified_page_views": 1, "engagement.visitors.value": 4,
		"engagement.sessions_started.current": 5,
		"automated.requests.current":          6, "automated.ai_requests": 4, "automated.agents": 2, "automated.verified_requests": 3,
		"automated.failed_verification_requests": 1, "automated.unidentified_requests": 1,
		"ai_referrals.0.sessions": 1,
		// The edge's estimate stands apart: every request Cloudflare saw in the zone, cached ones included.
		"edge.estimated_requests": 93, "edge.served_from_cache": 43, "edge.automated_requests": 16, "edge.ai_requests": 11,
	} {
		keys := strings.Split(path, ".")
		args := make([]any, len(keys))
		for i, k := range keys {
			args[i] = k
			if n, err := strconv.Atoi(k); err == nil {
				args[i] = n
			}
		}
		if got := num(o, args...); got != want {
			t.Errorf("overview %s: %v, want %v", path, got, want)
		}
	}
	if dig(o, "requests", "previous") != nil || dig(o, "engagement", "visitors", "unit") != "visitors" {
		t.Errorf("before Tide's first observation the previous period is unknown, not zero: %v", dig(o, "requests"))
	}
	if dig(o, "ai_referrals", 0, "service") != "chatgpt" || dig(o, "automated", "top_agents", 0, "id") != "gptbot" {
		t.Errorf("AI referrals %v, top agents %v", dig(o, "ai_referrals"), dig(o, "automated", "top_agents"))
	}
	// The day starts before Tide's first observation (12:00), so it's partial, and says why.
	if c := bodies["overview"]["coverage"]; dig(c, "state") != "partial" || len(dig(c, "notes").([]any)) != 1 || len(dig(c, "gaps").([]any)) != 0 {
		t.Errorf("coverage for the observed day: %v", c)
	}
	if c := bodies["overview-default-range"]["coverage"]; dig(c, "state") != "partial" || len(dig(c, "notes").([]any)) == 0 {
		t.Errorf("a range starting before the first observation: %v", c)
	}
	if got := num(bodies["overview-project"]["data"], "requests", "current"); got != 13 {
		t.Errorf("example-site requests: %v", got)
	}

	tr := bodies["traffic"]["data"]
	if num(tr, "classification_basis", "user_agent") != 21 || num(tr, "classification_basis", "not_logged") != 1 ||
		num(tr, "classification_basis", "none") != 0 || num(tr, "traffic_classes", "automated") != 6 {
		t.Errorf("traffic classes %v, basis %v", dig(tr, "traffic_classes"), dig(tr, "classification_basis"))
	}
	// Sonar's requests at the edge are excluded, as at the origin, and counted apart.
	if num(tr, "edge", "excluded_requests") != 30 || num(tr, "edge", "estimated_requests") != 93 {
		t.Errorf("traffic edge: %v", dig(tr, "edge"))
	}
	if ta := bodies["traffic-automated"]["data"]; num(ta, "traffic_classes", "browser") != 0 || num(ta, "traffic_classes", "automated") != 6 {
		t.Errorf("automated traffic: %v", dig(ta, "traffic_classes"))
	}

	ag := bodies["agents"]["data"]
	if num(ag, "requests") != 6 || dig(ag, "agents", 0, "agent", "id") != "gptbot" || num(ag, "agents", 0, "requests") != 4 ||
		num(ag, "agents", 0, "verification", "verified") != 3 || num(ag, "agents", 0, "verification", "failed") != 1 {
		t.Errorf("agents: %v", ag)
	}
	// A cataloged agent that sent nothing answers with zeros, not 404.
	if code, m, _ := j.get(t, "/v1/agents/bingbot?"+day, vistaToken); code != 200 || num(m, "data", "stats", "requests") != 0 ||
		dig(m, "data", "stats", "agent", "operator") != "Microsoft" {
		t.Errorf("an agent without requests: %d %v", code, dig(m, "data", "stats"))
	}
	if gd := bodies["agent"]["data"]; num(gd, "stats", "html_pages") != 3 || dig(gd, "stats", "agent", "operator") != "OpenAI" || num(gd, "edge", "estimated_requests") != 8 {
		t.Errorf("agent detail: %v", gd)
	}

	vs := dig(bodies["visitors"]["data"], "items").([]any)
	if len(vs) != 7 {
		t.Fatalf("visitors: %d", len(vs))
	}
	for _, v := range vs {
		if l, _ := dig(v, "label").(string); !strings.HasPrefix(l, "Visitor #") {
			t.Errorf("label %q", l)
		}
	}

	vd := bodies["visitor"]["data"]
	// A's browser sessions and its script's own.
	if dig(vd, "addresses", 0, "ip") != testdb.IPA || len(dig(vd, "recent_sessions").([]any)) != 3 {
		t.Errorf("visitor detail: %v", vd)
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM tide.access_audit WHERE consumer = 'vista' AND subject = $1`, A); n != 1 {
		t.Errorf("audit rows: %d", n)
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM tide.access_audit`); n != 1 {
		t.Errorf("a refused or missing read was audited: %d rows", n)
	}

	sd := bodies["session"]["data"]
	if num(sd, "session", "events") != 12 || len(dig(sd, "timeline").([]any)) != 12 {
		t.Errorf("session timeline: %v", dig(sd, "session"))
	}
	var evidence []string
	for _, s := range dig(sd, "transitions").([]any) {
		evidence = append(evidence, dig(s, "evidence").(string)+":"+dig(s, "to", "path").(string))
	}
	want := []string{"inferred_chronology:/about", "inferred_chronology:/projects", "observed_referrer:/", "inferred_chronology:/"}
	if strings.Join(evidence, " ") != strings.Join(want, " ") {
		t.Errorf("transitions %v, want %v", evidence, want)
	}

	if items := dig(bodies["events-auth"]["data"], "items").([]any); len(items) != 2 || dig(items[0], "auth_allowed") != false {
		t.Errorf("auth events: %v", items)
	}
	sec := bodies["security"]
	if dig(sec, "coverage", "state") == "" || len(dig(sec, "coverage", "sources").([]any)) != 3 {
		t.Errorf("security coverage covers Cloudflare's sources only: %v", dig(sec, "coverage"))
	}
}

func TestJourneyPagination(t *testing.T) {
	j := newJourneyAPI(t)
	seen := map[string]bool{}
	path := "/v1/events?" + day + "&limit=5"
	pages := 0
	for {
		status, m, body := j.get(t, path, vistaToken)
		if status != 200 {
			t.Fatalf("%d %s", status, body)
		}
		items := dig(m, "data", "items").([]any)
		for _, it := range items {
			id := dig(it, "id").(string)
			if seen[id] {
				t.Errorf("event %s on two pages", id)
			}
			seen[id] = true
		}
		pages++
		if pages == 1 {
			golden(t, "events-page-1", status, body)
		}
		next, _ := dig(m, "data", "next_cursor").(string)
		if next == "" {
			break
		}
		path = "/v1/events?" + day + "&limit=5&cursor=" + url.QueryEscape(next)
		// A cursor belongs to its list.
		if pages == 1 {
			if s, _, _ := j.get(t, "/v1/sessions?"+day+"&cursor="+url.QueryEscape(next), vistaToken); s != 400 {
				t.Errorf("an events cursor on sessions: %d", s)
			}
		}
	}
	if len(seen) != 28 || pages != 6 {
		t.Errorf("%d events over %d pages", len(seen), pages)
	}

	// Ascending order gives the same events reversed.
	status, m, _ := j.get(t, "/v1/events?"+day+"&limit=500&order=asc", vistaToken)
	if status != 200 || len(dig(m, "data", "items").([]any)) != 28 {
		t.Fatalf("asc: %d", status)
	}
	var prev time.Time
	for _, it := range dig(m, "data", "items").([]any) {
		ts, err := time.Parse(time.RFC3339Nano, dig(it, "time").(string))
		if err != nil || ts.Before(prev) {
			t.Errorf("asc isn't ascending at %v", dig(it, "time"))
		}
		prev = ts
	}

	// Filters narrow the events.
	for q, n := range map[string]int{
		"host=status.example.com": 3, "project=personal-site": 6, "kind=security": 1, "source=cloudflare_access": 2,
		"visitor=" + testjourney.VisitorOf(testdb.IPC): 2, "event=newsletter&action=subscribe": 1,
		"traffic=automated": 6, "traffic=browser": 17, "agent=gptbot": 4, "verification=failed": 1, "category=ai": 4,
		"category=http_client": 1, "traffic=automated&project=personal-site": 1,
	} {
		status, m, body := j.get(t, "/v1/events?"+day+"&limit=500&"+q, vistaToken)
		if status != 200 {
			t.Errorf("%s: %d %s", q, status, body)
			continue
		}
		if got := len(dig(m, "data", "items").([]any)); got != n {
			t.Errorf("%s: %d events, want %d", q, got, n)
		}
	}

	// Sessions page too.
	status, m, _ = j.get(t, "/v1/sessions?"+day+"&limit=3", vistaToken)
	next, _ := dig(m, "data", "next_cursor").(string)
	if status != 200 || len(dig(m, "data", "items").([]any)) != 3 || next == "" {
		t.Fatalf("sessions page 1: %d %v", status, m)
	}
	_, m, _ = j.get(t, "/v1/sessions?"+day+"&limit=3&cursor="+url.QueryEscape(next), vistaToken)
	if len(dig(m, "data", "items").([]any)) != 3 || dig(m, "data", "next_cursor") == nil {
		t.Errorf("sessions page 2: %v", dig(m, "data"))
	}
	for q, n := range map[string]int{"traffic=browser": 5, "traffic=automated": 4, "agent=gptbot": 2} {
		_, m, body := j.get(t, "/v1/sessions?"+day+"&limit=100&"+q, vistaToken)
		if got := len(dig(m, "data", "items").([]any)); got != n {
			t.Errorf("sessions %s: %d, want %d: %s", q, got, n, body)
		}
	}
}

func TestCoverageStates(t *testing.T) {
	j := newJourneyAPI(t)
	ctx := context.Background()
	dayFrom, dayTo := testdb.JourneyDay, testdb.JourneyDay.Add(24*time.Hour)
	at := func(now time.Time, sources []analytics.SourceInfo, from, to time.Time, kinds ...string) analytics.Coverage {
		t.Helper()
		e := &analytics.Engine{DB: j.l.DB.Store.Read, Now: func() time.Time { return now }, Sources: sources}
		c, err := e.Coverage(ctx, analytics.Scope{From: from, To: to, Kinds: kinds})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	write := func(name string, c analytics.Coverage) {
		b, _ := json.Marshal(c)
		golden(t, "coverage-"+name, 200, b)
	}
	now := testdb.JourneyNow
	disabledOnly := []analytics.SourceInfo{{Source: domain.SourceAccess, Partition: "account", Capability: "disabled", Note: "off until enabled in the settings"}}
	unknown := []analytics.SourceInfo{{Source: "cloudflare_security", Partition: "zone-other", Capability: "sampled", PollInterval: time.Minute}}

	cases := []struct {
		name string
		c    analytics.Coverage
	}{
		{"complete_within_observed_scope", at(now, journeySources, dayFrom.Add(12*time.Hour), dayTo)},
		{"partial", at(now, journeySources, dayFrom, dayTo.Add(24*time.Hour))},
		{"sampled", at(now, journeySources[2:3], dayFrom.Add(12*time.Hour), dayTo)},
		{"unknown", at(now, unknown, dayFrom, dayTo)},
		{"disabled", at(now, disabledOnly, dayFrom, dayTo)},
		{"stale", at(now.Add(time.Hour), journeySources, dayFrom.Add(12*time.Hour), now.Add(time.Hour))},
	}
	for _, c := range cases {
		if c.c.State != c.name {
			t.Errorf("%s: got %s: %+v", c.name, c.c.State, c.c)
		}
		write(c.name, c.c)
	}
	// A source that has never answered beside ones that have: the answer is only part of the data.
	c := at(now, append(append([]analytics.SourceInfo{}, journeySources[:2]...), unknown...), dayFrom.Add(12*time.Hour), dayTo)
	if c.State != "partial" || c.Sources[2].State != "unknown" {
		t.Errorf("one source never answered: %+v", c)
	}
	write("partial-never-answered", c)
	// A gap in the range makes it partial and is listed.
	if _, err := j.l.DB.Store.Write.Exec(ctx, `INSERT INTO tide.gaps (source, partition, kind, from_ts, to_ts, detail, fingerprint)
		VALUES ('blackbox', 'docker', 'dropped', $1, $2, 'buffer full', 'fp-1')`, dayFrom.Add(12*time.Hour+30*time.Minute), dayFrom.Add(12*time.Hour+31*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c = at(now, journeySources, dayFrom.Add(12*time.Hour), dayTo)
	if c.State != "partial" || len(c.Gaps) != 1 {
		t.Errorf("with a gap: %+v", c)
	}
	write("partial-gap", c)
	// A failing source is degraded, and the answer partial.
	if _, err := j.l.DB.Store.Write.Exec(ctx, `UPDATE tide.source_state SET consecutive_failures = 3, last_error = 'Cloudflare: 403: Authentication error'
		WHERE source = 'cloudflare_access'`); err != nil {
		t.Fatal(err)
	}
	c = at(now, journeySources, dayFrom.Add(12*time.Hour), dayTo)
	if c.State != "partial" || c.Sources[1].State != "degraded" {
		t.Errorf("degraded: %+v", c)
	}
}

// A failing source and an enabled one without its token are each named in attention, apart from the
// sources left off, and neither stops Blackbox's data from being served.
func TestSourceProblemsInStatus(t *testing.T) {
	j := newJourneyAPI(t)
	if _, err := j.l.DB.Store.Write.Exec(context.Background(), `UPDATE tide.source_state SET consecutive_failures = 3,
		last_error = 'Cloudflare: 403: Authentication error', last_error_at = $1 WHERE source = 'cloudflare_access'`, testdb.JourneyNow.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	j.reg.Update("cloudflare_security", func(s *health.Source) {
		s.State, s.DisabledReason = health.Misconfigured, "enabled in the settings, but TIDE_CLOUDFLARE_ANALYTICS_TOKEN isn't set"
	})
	code, m, body := j.get(t, "/v1/status", sonarToken)
	if code != 200 {
		t.Fatalf("status: %d", code)
	}
	want := []any{
		"cloudflare_access/account is degraded: Cloudflare: 403: Authentication error",
		"cloudflare_security is off: enabled in the settings, but TIDE_CLOUDFLARE_ANALYTICS_TOKEN isn't set",
	}
	if got := dig(m, "data", "attention"); !reflect.DeepEqual(got, want) {
		t.Errorf("attention: %v", got)
	}
	if s := dig(m, "data", "sources", 0, "state"); s != "ok" {
		t.Errorf("blackbox: %v", s)
	}
	if s := dig(m, "data", "sources", 3, "state"); s != "ok" {
		t.Errorf("edge: %v", s)
	}
	// Address lists don't decide coverage: one never loaded is unknown, and not a problem by itself.
	if s, l := dig(m, "data", "sources", 4, "state"), dig(m, "data", "sources", 5, "state"); s != "ok" || l != "unknown" {
		t.Errorf("address lists: %v %v", s, l)
	}
	golden(t, "status-source-problems", code, body)
	if code, m, _ := j.get(t, "/v1/overview?"+day, vistaToken); code != 200 || num(m, "data", "engagement", "page_views", "current") != 11 {
		t.Errorf("overview with a failing source: %d %v", code, dig(m, "data", "engagement"))
	}
	// Failing since its first attempt, as with a wrong token on the first day.
	if _, err := j.l.DB.Store.Write.Exec(context.Background(), `UPDATE tide.source_state SET last_success_at = NULL WHERE source = 'cloudflare_access'`); err != nil {
		t.Fatal(err)
	}
	_, m, _ = j.get(t, "/v1/status", sonarToken)
	if s := dig(m, "data", "sources", 1, "state"); s != "unknown" {
		t.Errorf("never answered: %v", s)
	}
	if got := dig(m, "data", "attention", 0); got != "cloudflare_access/account has never answered: Cloudflare: 403: Authentication error" {
		t.Errorf("attention: %v", dig(m, "data", "attention"))
	}
}

// TestMetadataInStatus: a failing or stale Sonar shows as the metadata source's state, labels Tide
// couldn't use are listed, and none of it touches the answers' coverage. A source that recovered
// shows no error, only when it last failed.
func TestMetadataInStatus(t *testing.T) {
	j := newJourneyAPI(t)
	ctx := context.Background()
	if _, err := j.l.DB.Store.Write.Exec(ctx, `UPDATE tide.source_state SET consecutive_failures = 2, last_error = $1, last_error_at = $2
		WHERE source = 'sonar'`, "Sonar: its snapshot is stale (fresh: false, generated 2026-03-02T14:50:00Z)", testdb.JourneyNow.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	j.reg.Update(ingest.MetadataWorker, func(s *health.Source) {
		s.Warnings = []string{"typo-web/site: label com.mobasity.analytics is invalid, so its hostnames keep their last known policy"}
	})
	_, m, _ := j.get(t, "/v1/status", sonarToken)
	want := []any{
		"sonar/projects is degraded: Sonar: its snapshot is stale (fresh: false, generated 2026-03-02T14:50:00Z)",
		"sonar: typo-web/site: label com.mobasity.analytics is invalid, so its hostnames keep their last known policy",
	}
	if got := dig(m, "data", "attention"); !reflect.DeepEqual(got, want) {
		t.Errorf("attention: %v", got)
	}
	if s, c := dig(m, "data", "sources", 6, "source"), dig(m, "data", "sources", 6, "capability"); s != "sonar" || c != "reference" {
		t.Errorf("metadata source: %v %v", s, c)
	}
	if code, m, _ := j.get(t, "/v1/overview?"+day, vistaToken); code != 200 || strings.Contains(fmt.Sprint(dig(m, "coverage", "sources")), "sonar") {
		t.Errorf("a failing Sonar is in an answer's coverage: %d %v", code, dig(m, "coverage"))
	}

	// Recovered: the next read clears the error and keeps when it happened.
	err := j.l.DB.Store.InBatch(ctx, j.l.Lease.Generation, func(tx pgx.Tx) error {
		return ingest.SaveProgress(ctx, tx, ingest.SourceSonar, ingest.MetadataPartition, ingest.Progress{Coverage: "loaded"})
	})
	if err != nil {
		t.Fatal(err)
	}
	j.reg.Update(ingest.MetadataWorker, func(s *health.Source) { s.Warnings = nil })
	_, m, _ = j.get(t, "/v1/sources", sonarToken)
	if e, at := dig(m, "data", 6, "last_error"), dig(m, "data", 6, "last_error_at"); e != "" || at == nil {
		t.Errorf("after recovering: last_error %v, last_error_at %v", e, at)
	}
	_, m, _ = j.get(t, "/v1/status", sonarToken)
	if got := dig(m, "data", "attention"); !reflect.DeepEqual(got, []any{}) {
		t.Errorf("attention after recovering: %v", got)
	}
}

func TestErrorFixtures(t *testing.T) {
	// The answers that need no database: method, rate limit and start-up.
	s := newTestServer(t, true)
	req := httptest.NewRequest(http.MethodPost, "/v1/overview", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	golden(t, "error-method-not-allowed", w.Code, w.Body.Bytes())
	for i := 0; i < cap(s.sem); i++ {
		s.sem <- struct{}{}
	}
	w = get(s, "/v1/overview", vistaToken)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("rate limit: %d", w.Code)
	}
	golden(t, "error-rate-limited", w.Code, w.Body.Bytes())
	w = get(newTestServer(t, false), "/v1/overview", vistaToken)
	golden(t, "error-unavailable", w.Code, w.Body.Bytes())
	w = get(newTestServer(t, true), "/v1/events?limit=0", vistaToken)
	golden(t, "error-invalid-parameter", w.Code, w.Body.Bytes())
	// A database that fails, and one that runs out of time.
	for name, err := range map[string]error{
		"error-database-unavailable": errors.New("database: connection refused"),
		"error-timeout":              fmt.Errorf("database: counting requests: %w", context.DeadlineExceeded),
	} {
		srv, nerr := New(Options{Engine: &analytics.Engine{DB: failing{err}, Now: time.Now},
			Getenv:    tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken}),
			Available: func() bool { return true }, Now: time.Now})
		if nerr != nil {
			t.Fatal(nerr)
		}
		w = get(srv, "/v1/overview", vistaToken)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", name, w.Code)
		}
		golden(t, name, w.Code, w.Body.Bytes())
	}
	w = get(s, "/healthz", "")
	golden(t, "healthz", w.Code, w.Body.Bytes())
	w = get(s, "/readyz", "")
	golden(t, "readyz-not-ready", w.Code, w.Body.Bytes())
}

// failing is a database whose every query fails with err.
type failing struct{ err error }

func (f failing) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, f.err }
func (f failing) QueryRow(context.Context, string, ...any) pgx.Row        { return failedRow{f.err} }
func (f failing) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, f.err
}

type failedRow struct{ err error }

func (r failedRow) Scan(...any) error { return r.err }
