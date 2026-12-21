package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/store"
	"github.com/lsariol/tide/internal/testdb"
)

// cfMock is a mock Cloudflare API holding the journey's Access events, security events and edge estimates.
type cfMock struct {
	*httptest.Server
	mu       sync.Mutex
	access   []cloudflare.AccessEvent
	security []cloudflare.SecurityEvent
	edge     []cloudflare.EdgeGroup
	// fail answers the next n requests with status (and Retry-After for 429).
	failStatus int
	failCount  int
	// ignorePage answers every Access page with page 1, as an API that ignores page would.
	ignorePage bool
	calls      atomic.Int64
}

func newCFMock(access []cloudflare.AccessEvent, security []cloudflare.SecurityEvent, edge []cloudflare.EdgeGroup) *cfMock {
	m := &cfMock{access: access, security: security, edge: edge}
	m.Server = httptest.NewServer(http.HandlerFunc(m.serve))
	return m
}

func (m *cfMock) serve(w http.ResponseWriter, r *http.Request) {
	m.calls.Add(1)
	m.mu.Lock()
	if m.failCount > 0 {
		m.failCount--
		status := m.failStatus
		m.mu.Unlock()
		if status == 429 {
			w.Header().Set("Retry-After", "1")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"mock failure"}]}`))
		return
	}
	m.mu.Unlock()
	switch r.URL.Path {
	case "/accounts/acct-test/access/logs/access_requests":
		q := r.URL.Query()
		since, _ := time.Parse(time.RFC3339, q.Get("since"))
		until, _ := time.Parse(time.RFC3339, q.Get("until"))
		page, _ := strconv.Atoi(q.Get("page"))
		per, _ := strconv.Atoi(q.Get("per_page"))
		if m.ignorePage {
			page = 1
		}
		var in []cloudflare.AccessEvent
		for _, e := range m.access {
			if !e.CreatedAt.Before(since) && !e.CreatedAt.After(until) {
				in = append(in, e)
			}
		}
		lo := min((page-1)*per, len(in))
		hi := min(lo+per, len(in))
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": in[lo:hi]})
	case "/graphql":
		var body struct {
			Query     string `json:"query"`
			Variables struct {
				Limit  int `json:"limit"`
				Filter struct {
					Geq string `json:"datetime_geq"`
					Lt  string `json:"datetime_lt"`
				} `json:"filter"`
			} `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		from, _ := time.Parse(time.RFC3339, body.Variables.Filter.Geq)
		to, _ := time.Parse(time.RFC3339, body.Variables.Filter.Lt)
		if strings.Contains(body.Query, "httpRequestsAdaptiveGroups") {
			m.serveEdge(w, from, to, body.Variables.Limit, strings.Contains(body.Query, "clientRequestPath"))
			return
		}
		out := []cloudflare.SecurityEvent{}
		for _, e := range m.security {
			if !e.Datetime.Before(from) && e.Datetime.Before(to) && len(out) < body.Variables.Limit {
				out = append(out, e)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"viewer": map[string]any{
			"zones": []any{map[string]any{"firewallEventsAdaptive": out}}}}})
	default:
		w.WriteHeader(404)
	}
}

// serveEdge answers an edge query: the groups in [from, to), merged by everything but the path
// when paths aren't asked for, largest first, up to limit.
func (m *cfMock) serveEdge(w http.ResponseWriter, from, to time.Time, limit int, paths bool) {
	m.mu.Lock()
	type key struct {
		hour                  time.Time
		host, ua, path, cache string
		status                int
	}
	sums := map[key]*cloudflare.EdgeGroup{}
	var order []key
	for _, g := range m.edge {
		if g.Hour.Before(from) || !g.Hour.Before(to) {
			continue
		}
		k := key{g.Hour, g.Host, g.UserAgent, g.Path, g.CacheStatus, g.Status}
		if !paths {
			k.path = ""
		}
		if s, ok := sums[k]; ok {
			s.Count, s.Bytes = s.Count+g.Count, s.Bytes+g.Bytes
			continue
		}
		c := g
		sums[k] = &c
		order = append(order, k)
	}
	m.mu.Unlock()
	sort.SliceStable(order, func(i, j int) bool { return sums[order[i]].Count > sums[order[j]].Count })
	out := []any{}
	for _, k := range order {
		if len(out) == limit {
			break
		}
		g := sums[k]
		dims := map[string]any{"datetimeHour": g.Hour.Format(time.RFC3339), "clientRequestHTTPHost": g.Host, "userAgent": g.UserAgent,
			"edgeResponseStatus": g.Status, "cacheStatus": g.CacheStatus}
		if paths {
			dims["clientRequestPath"] = g.Path
		}
		out = append(out, map[string]any{"count": g.Count, "avg": map[string]any{"sampleInterval": g.SampleInterval},
			"sum": map[string]any{"edgeResponseBytes": g.Bytes}, "dimensions": dims})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"viewer": map[string]any{
		"zones": []any{map[string]any{"httpRequestsAdaptiveGroups": out}}}}})
}

type harness struct {
	db     *testdb.DB
	cfg    *config.File
	runner *Runner
	feed   *testdb.FeedServer
	cf     *cfMock
	lease  *store.Lease
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newHarness(t *testing.T, settings string) *harness {
	t.Helper()
	db := testdb.Open(t)
	cfg, err := config.Parse([]byte(settings))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{db: db, cfg: &cfg}
	h.feed = testdb.NewFeedServer(testdb.JourneyFeed(), testdb.JourneyEpoch)
	t.Cleanup(h.feed.Close)
	h.cf = newCFMock(testdb.JourneyAccess(), testdb.JourneySecurity(), testdb.JourneyEdge())
	t.Cleanup(h.cf.Close)
	h.cfg.Cloudflare.APIBase = h.cf.URL
	lease, ok, err := store.AcquireLease(context.Background(), db.AppURL, "test")
	if err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	t.Cleanup(lease.Release)
	h.lease = lease
	if err := SyncProjects(context.Background(), db.Store.Write, h.cfg); err != nil {
		t.Fatal(err)
	}
	h.runner = &Runner{Cfg: h.cfg, Store: db.Store, Proc: NewProcessor(h.cfg, testdb.JourneyKey), Norm: NewNormalizer(h.cfg),
		Health: health.New(testdb.JourneyNow), Log: quietLog(), Now: func() time.Time { return testdb.JourneyNow }, Generation: lease.Generation}
	h.runner.Proc.SetRanges(domain.Ranges{"openai-gptbot": {netip.MustParsePrefix(testdb.JourneyRanges)}})
	return h
}

func (h *harness) sources() Sources {
	return Sources{Blackbox: blackbox.New(h.feed.URL, "tide-test-token-0123456789-0123456789"),
		Access: cloudflare.New(h.cf.URL, "cf-access-token"), Security: cloudflare.New(h.cf.URL, "cf-analytics-token"),
		Edge: cloudflare.New(h.cf.URL, "cf-analytics-token")}
}

// runUntil runs the workers until done reports true, or fails the test after a timeout.
func (h *harness) runUntil(t *testing.T, src Sources, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- h.runner.Run(ctx, src) }()
	deadline := time.Now().Add(60 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			cancel()
			<-errc
			t.Fatalf("workers didn't finish: %+v", h.runner.Health.Sources())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("workers: %v", err)
	}
}

func (h *harness) state(t *testing.T, source, partition string) State {
	t.Helper()
	st, err := LoadState(context.Background(), h.db.Store.Write, source, partition)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// caughtUp reports every journey source at its end.
func (h *harness) caughtUp(t *testing.T) func() bool {
	return func() bool {
		bb := h.state(t, domain.SourceBlackbox, "feed")
		ac := h.state(t, domain.SourceAccess, "account")
		sc := h.state(t, domain.SourceSecurity, "zone-test")
		ed := h.state(t, domain.SourceEdge, "zone-test")
		return bb.Cursor == h.feed.Final() && ac.WindowEnd != nil && ac.WindowEnd.Equal(testdb.JourneyNow.Add(-time.Minute)) &&
			sc.WindowEnd != nil && sc.WindowEnd.Equal(testdb.JourneyNow.Add(-2*time.Minute)) &&
			ed.WindowEnd != nil && ed.WindowEnd.Equal(testdb.JourneyNow)
	}
}

func journey(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, testdb.JourneySettings)
	h.runUntil(t, h.sources(), h.caughtUp(t))
	return h
}

func scalar[T any](t *testing.T, h *harness, q string, args ...any) T {
	t.Helper()
	var v T
	if err := h.db.Store.Write.QueryRow(context.Background(), q, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v
}

func visitorOf(ip string) string {
	a, _ := domain.ParseIP(ip)
	return domain.VisitorID(testdb.JourneyKey, domain.EpochOf(testdb.JourneyDay), a)
}

// snapshot is everything derived, for comparing a replay or a rebuild.
func snapshot(t *testing.T, h *harness) string {
	t.Helper()
	rows, err := h.db.Store.Write.Query(context.Background(), `SELECT
		(SELECT json_agg(e ORDER BY e.id) FROM (SELECT id, kind, occurred_at, project_id, host, path, visitor_id, session_id,
		   is_page_view, meaningful, excluded, related_event_id, ua_class, agent_id, agent_verification, referrer_service, automation
		   FROM tide.events) e)::text,
		(SELECT json_agg(s ORDER BY s.id) FROM (SELECT id, visitor_id, started_at, ended_at, events, page_views, entry_path, exit_path,
		   projects, is_returning, client_group, traffic_class, agent_id, referrer_service, automation FROM tide.sessions) s)::text,
		(SELECT json_agg(v ORDER BY v.id) FROM (SELECT id, epoch, first_seen, last_seen, events, page_views, sessions FROM tide.visitors) v)::text`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	rows.Next()
	var a, b, c *string
	if err := rows.Scan(&a, &b, &c); err != nil {
		t.Fatal(err)
	}
	s := func(p *string) string {
		if p == nil {
			return "null"
		}
		return *p
	}
	return s(a) + "\n" + s(b) + "\n" + s(c)
}

func TestJourneyCounts(t *testing.T) {
	h := journey(t)
	A, B, C, D := visitorOf(testdb.IPA), visitorOf(testdb.IPB), visitorOf(testdb.IPC), visitorOf(testdb.IPD)
	GPT, Fake, Bot := visitorOf(testdb.IPGPT), visitorOf(testdb.IPFake), visitorOf(testdb.IPBot)

	checks := []struct {
		name string
		q    string
		want int64
	}{
		{"observations", `SELECT count(*) FROM tide.observations`, 25 + 2 + 1},
		{"events", `SELECT count(*) FROM tide.events`, 28},
		{"canonical requests", `SELECT count(*) FROM tide.events WHERE kind = 'http' AND excluded IS NULL`, 22},
		{"excluded requests", `SELECT count(*) FROM tide.events WHERE kind = 'http' AND excluded IS NOT NULL`, 2},
		{"page views", `SELECT count(*) FROM tide.events WHERE is_page_view`, 15},
		{"legacy page views", `SELECT count(*) FROM tide.events WHERE is_page_view AND page_view_basis = 'legacy_path'`, 1},
		{"one observation per event", `SELECT count(*) FROM tide.events WHERE merge_state <> 'single' OR ip_conflict`, 0},
		{"auth", `SELECT count(*) FROM tide.events WHERE kind = 'auth'`, 2},
		{"security", `SELECT count(*) FROM tide.events WHERE kind = 'security' AND sampled AND sample_interval = 10`, 1},
		{"custom", `SELECT count(*) FROM tide.events WHERE kind = 'custom'`, 1},
		{"visitors", `SELECT count(*) FROM tide.visitors`, 7},
		{"sessions", `SELECT count(*) FROM tide.sessions`, 9},
		{"unassociated canonical", `SELECT count(*) FROM tide.events WHERE kind = 'http' AND excluded IS NULL AND visitor_id IS NULL`, 1},
		{"no event without a session but the unassociated", `SELECT count(*) FROM tide.events WHERE visitor_id IS NOT NULL AND session_id IS NULL`, 0},
		// Traffic classes: the browsers, and six automated requests.
		{"automated", `SELECT count(*) FROM tide.events WHERE excluded IS NULL AND ua_class = 'automated'`, 6},
		{"browser", `SELECT count(*) FROM tide.events WHERE kind = 'http' AND excluded IS NULL AND ua_class = 'browser'`, 15},
		{"historical line", `SELECT count(*) FROM tide.events WHERE legacy AND ua_class = 'unknown' AND client_basis = 'not_logged'`, 1},
		{"read from the User-Agent", `SELECT count(*) FROM tide.events WHERE kind = 'http' AND client_basis = 'user_agent'`, 23},
		{"verified GPTBot", `SELECT count(*) FROM tide.events WHERE agent_id = 'gptbot' AND agent_verification = 'verified'`, 3},
		{"impersonated GPTBot", `SELECT count(*) FROM tide.events WHERE agent_id = 'gptbot' AND agent_verification = 'failed'`, 1},
		{"curl", `SELECT count(*) FROM tide.events WHERE agent_id = 'curl' AND agent_category = 'http_client' AND agent_verification = 'unverified'`, 1},
		{"unnamed crawler", `SELECT count(*) FROM tide.events WHERE agent_id IS NULL AND agent_token = 'ExampleBot' AND agent_category = 'other_bot'`, 1},
		{"no token on browsers", `SELECT count(*) FROM tide.events WHERE ua_class <> 'automated' AND agent_token IS NOT NULL`, 0},
		{"AI referral", `SELECT count(*) FROM tide.events WHERE referrer_service = 'chatgpt'`, 1},
		{"AI referral session", `SELECT count(*) FROM tide.sessions WHERE referrer_service = 'chatgpt' AND client_group = 'h'`, 1},
		{"automated sessions", `SELECT count(*) FROM tide.sessions WHERE traffic_class = 'automated' AND client_group LIKE 'a:%'`, 4},
		{"the visitor's client is its browser", `SELECT count(*) FROM tide.visitors WHERE ua_class = 'browser' AND ua_browser = 'firefox'`, 1},
		// GPTBot's two /docs groups differ only by query string, which isn't kept: one row.
		{"edge rows", `SELECT count(*) FROM tide.edge_traffic`, 8},
	}
	for _, c := range checks {
		if got := scalar[int64](t, h, c.q); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}

	type sess struct {
		visitor          string
		events, pv       int
		entry, exit      string
		projects         []string
		returning        bool
		startHH, startMM int
	}
	rows, err := h.db.Store.Write.Query(context.Background(), `SELECT visitor_id, events, page_views, entry_path, exit_path, projects, is_returning, started_at
		FROM tide.sessions ORDER BY started_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []sess
	for rows.Next() {
		var s sess
		var started time.Time
		if err := rows.Scan(&s.visitor, &s.events, &s.pv, &s.entry, &s.exit, &s.projects, &s.returning, &started); err != nil {
			t.Fatal(err)
		}
		s.startHH, s.startMM = started.UTC().Hour(), started.UTC().Minute()
		got = append(got, s)
	}
	rows.Close()
	want := []sess{
		// 12:00–12:33: three sites, the late 12:05 page, the Access denial, the custom event, and context
		// (stylesheet, heartbeat, sampled security action); 12:33 joins on the same page after 20 minutes.
		{A, 12, 6, "/", "/", []string{"example-site", "personal-site", "status-site"}, false, 12, 0},
		// The script on A's address is its own session, inside A's, and takes nothing from it.
		{A, 1, 0, "/api/status", "/api/status", []string{"personal-site"}, false, 12, 4},
		// GPTBot's pages, with robots.txt as context.
		{GPT, 3, 2, "/docs", "/guide", []string{"example-site"}, false, 12, 15},
		{Fake, 1, 1, "/", "/", []string{"example-site"}, false, 12, 18},
		{B, 3, 1, "/docs", "/docs", []string{"example-site"}, false, 12, 40},
		{C, 2, 2, "/", "/docs", []string{"example-site"}, false, 13, 0},
		{D, 1, 1, "/guide", "/guide", []string{"example-site"}, false, 13, 30},
		{Bot, 1, 0, "/docs", "/docs", []string{"example-site"}, false, 13, 40},
		{A, 1, 1, "/", "/", []string{"personal-site"}, true, 14, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("sessions: %+v", got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.visitor != w.visitor || g.events != w.events || g.pv != w.pv || g.entry != w.entry || g.exit != w.exit ||
			g.returning != w.returning || g.startHH != w.startHH || g.startMM != w.startMM || len(g.projects) != len(w.projects) {
			t.Errorf("session %d: got %+v, want %+v", i, g, w)
		}
	}

	// The custom event took its request's visitor; the security action stays context, related to nothing.
	if v := scalar[string](t, h, `SELECT visitor_id FROM tide.events WHERE kind = 'custom'`); v != A {
		t.Errorf("custom event visitor %s", v)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'custom' AND related_event_id IS NOT NULL AND attrs ? 'email'`); n != 0 {
		t.Error("the custom event kept an attribute outside the allowlist")
	}
	// The legacy line's copied address made no visitor.
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE legacy AND visitor_id IS NULL AND ip_trust = 1`); n != 1 {
		t.Errorf("legacy trust: %d", n)
	}
	// The referrer is stored without its query.
	if r := scalar[string](t, h, `SELECT referrer FROM tide.events WHERE ray_id = '8c3f0b1e2a4d5f6e'`); r != "https://personal.example.com/about" {
		t.Errorf("referrer %q", r)
	}

	// Source state: the feed's cursor and counters, the windows, and no gaps.
	bb := h.state(t, domain.SourceBlackbox, "feed")
	if bb.Epoch != testdb.JourneyEpoch {
		t.Errorf("epoch %q", bb.Epoch)
	}
	var recv, acc, ign, mal, lost int64
	if err := h.db.Store.Write.QueryRow(context.Background(), `SELECT received, accepted, ignored, malformed, attrs_lost FROM tide.source_state
		WHERE source = 'blackbox' AND partition = 'feed'`).Scan(&recv, &acc, &ign, &mal, &lost); err != nil {
		t.Fatal(err)
	}
	if recv != 29 || acc != 25 || ign != 3 || mal != 1 || lost != 1 {
		t.Errorf("feed counters: received %d accepted %d ignored %d malformed %d attrs_lost %d", recv, acc, ign, mal, lost)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps`); n != 0 {
		t.Errorf("%d gaps", n)
	}
}

func TestReplayIsIdempotent(t *testing.T) {
	h := journey(t)
	before := snapshot(t, h)
	// Blackbox answers from the start again, with the same epoch: every record is a duplicate.
	if _, err := h.db.Store.Write.Exec(context.Background(), `UPDATE tide.source_state SET cursor = NULL WHERE source = 'blackbox'`); err != nil {
		t.Fatal(err)
	}
	calls := h.feed.Calls
	h.runUntil(t, Sources{Blackbox: h.sources().Blackbox}, func() bool {
		return h.state(t, domain.SourceBlackbox, "feed").Cursor == h.feed.Final() && h.feed.Calls > calls+2
	})
	if after := snapshot(t, h); after != before {
		t.Errorf("a replay changed derived data:\nbefore %s\nafter  %s", before, after)
	}
	if n := scalar[int64](t, h, `SELECT deduplicated FROM tide.source_state WHERE source = 'blackbox' AND partition = 'feed'`); n != 25 {
		t.Errorf("deduplicated %d", n)
	}
}

func TestEpochResetDeduplicates(t *testing.T) {
	h := journey(t)
	before := snapshot(t, h)
	// A restore: new epoch, the same lines under new ids, plus one new line.
	pages := testdb.JourneyFeed()
	var flat []blackbox.Record
	for _, p := range pages {
		flat = append(flat, p...)
	}
	for i := range flat {
		flat[i].ID += 1000
	}
	extra := flat[0]
	extra.ID, extra.TS = 5000, testdb.JourneyDay.Add(14*time.Hour+30*time.Minute)
	h.feed.Reset([][]blackbox.Record{flat, {extra}}, "epoch-two")
	h.runUntil(t, Sources{Blackbox: h.sources().Blackbox}, func() bool {
		return h.state(t, domain.SourceBlackbox, "feed").Cursor == h.feed.Final()
	})
	st := h.state(t, domain.SourceBlackbox, "feed")
	if st.Epoch != "epoch-two" {
		t.Fatalf("epoch %q", st.Epoch)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE source = 'blackbox' AND kind = 'epoch_reset'`); n != 1 {
		t.Errorf("epoch gap: %d", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events`); n != 29 {
		t.Errorf("events after the restore: %d, want 28 + 1", n)
	}
	_ = before
}

func TestCrashRollsBack(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	page := testdb.JourneyFeed()[0]
	var obs []domain.Observation
	for _, r := range page {
		if o, v, _ := h.runner.Norm.Blackbox(r, testdb.JourneyEpoch); v == Accepted {
			obs = append(obs, o)
		}
	}
	crash := errors.New("simulated crash after processing")
	err := h.db.Store.InBatch(context.Background(), h.runner.Generation, func(tx pgx.Tx) error {
		if _, err := h.runner.Proc.Apply(context.Background(), tx, obs); err != nil {
			return err
		}
		if err := SaveProgress(context.Background(), tx, domain.SourceBlackbox, "feed", Progress{SetCursor: true, Cursor: "x:1", Epoch: testdb.JourneyEpoch}); err != nil {
			return err
		}
		return crash
	})
	if !errors.Is(err, crash) {
		t.Fatal(err)
	}
	for _, table := range []string{"observations", "observation_ips", "events", "visitors", "sessions", "projects"} {
		if n := scalar[int64](t, h, `SELECT count(*) FROM tide.`+table); n != 0 && table != "projects" {
			t.Errorf("%s kept %d rows after a rollback", table, n)
		}
	}
	if st := h.state(t, domain.SourceBlackbox, "feed"); st.Cursor != "" {
		t.Errorf("the cursor moved: %q", st.Cursor)
	}
}

func TestFencing(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	if _, ok, err := store.AcquireLease(context.Background(), h.db.AppURL, "second"); err != nil || ok {
		t.Fatalf("a second instance took the lease: %v %v", ok, err)
	}
	// The first instance loses its lock; a second takes over and bumps the generation.
	h.lease.Release()
	l2, ok, err := store.AcquireLease(context.Background(), h.db.AppURL, "second")
	if err != nil || !ok {
		t.Fatalf("takeover: %v %v", ok, err)
	}
	defer l2.Release()
	err = h.db.Store.InBatch(context.Background(), h.runner.Generation, func(tx pgx.Tx) error { return nil })
	if !errors.Is(err, store.ErrFenced) {
		t.Fatalf("old generation wrote: %v", err)
	}
	// The workers stop rather than retry.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := h.runner.Run(ctx, Sources{Blackbox: h.sources().Blackbox}); !errors.Is(err, store.ErrFenced) {
		t.Fatalf("Run: %v", err)
	}
}

func TestWorkerIsolation(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cf.mu.Lock()
	h.cf.failStatus, h.cf.failCount = 403, 1<<30
	h.cf.mu.Unlock()
	h.runUntil(t, h.sources(), func() bool {
		ac := h.state(t, domain.SourceAccess, "account")
		return h.state(t, domain.SourceBlackbox, "feed").Cursor == h.feed.Final() && ac.Failures > 0
	})
	ac := h.state(t, domain.SourceAccess, "account")
	if ac.WindowEnd != nil || ac.LastError == "" {
		t.Errorf("access state %+v", ac)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'http'`); n != 24 {
		t.Errorf("the feed stalled behind a failing source: %d http events", n)
	}
	var note string
	for _, s := range h.runner.Health.Sources() {
		if s.Name == domain.SourceAccess {
			note = s.Note
		}
	}
	if note == "" {
		t.Error("an inaccessible source isn't reported as such")
	}
}

func TestDatabaseOutage(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Blackbox.RetryMin, h.cfg.Blackbox.RetryMax = 10*time.Millisecond, 50*time.Millisecond
	admin := h.db.Admin(t)
	leasePID := h.leasePID(t, admin)
	// Cut every pooled connection of the app role, but not the lease's.
	cut := func() {
		_, _ = admin.Exec(context.Background(), `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
			WHERE usename = 'tide_app' AND datname = current_database() AND pid <> $1`, leasePID)
	}
	// A full disk makes Postgres refuse writes; a read-only database does the same, for this database only.
	if _, err := admin.Exec(context.Background(), `ALTER DATABASE `+h.db.Name+` SET default_transaction_read_only = on`); err != nil {
		t.Fatal(err)
	}
	cut()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- h.runner.Run(ctx, Sources{Blackbox: h.sources().Blackbox}) }()
	failed := func() int64 {
		for _, s := range h.runner.Health.Sources() {
			if s.Name == domain.SourceBlackbox {
				return s.Failed
			}
		}
		return 0
	}
	for wait := time.Now().Add(20 * time.Second); failed() < 3; {
		if time.Now().After(wait) {
			t.Fatal("writes to a read-only database didn't fail")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := admin.Exec(context.Background(), `ALTER DATABASE `+h.db.Name+` RESET default_transaction_read_only`); err != nil {
		t.Fatal(err)
	}
	cut()
	// And connections lost while it recovers.
	for i := 0; i < 3; i++ {
		time.Sleep(30 * time.Millisecond)
		cut()
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		// The test's own reads may hit a cut connection too; only the workers must recover.
		st, err := LoadState(context.Background(), h.db.Store.Write, domain.SourceBlackbox, "feed")
		if err == nil && st.Cursor == h.feed.Final() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ingestion didn't recover from lost connections")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'http'`); n != 24 {
		t.Errorf("%d http events after the outage", n)
	}
}

// leasePID is the backend holding the ingestion lock, which an outage test leaves alone.
func (h *harness) leasePID(t *testing.T, admin *pgx.Conn) int32 {
	var pid int32
	err := admin.QueryRow(context.Background(), `SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND objid = ($1::bigint & x'ffffffff'::bigint) LIMIT 1`, int64(0x7469646501)).Scan(&pid)
	if err != nil {
		t.Fatalf("lease pid: %v", err)
	}
	return pid
}

func TestFeedErrorsKeepOrResetTheCursor(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Blackbox.RetryMin, h.cfg.Blackbox.RetryMax = 10*time.Millisecond, 20*time.Millisecond
	c := h.sources().Blackbox
	ctx := context.Background()
	if _, err := h.runner.blackboxStep(ctx, c); err != nil {
		t.Fatal(err)
	}
	cur := h.state(t, domain.SourceBlackbox, "feed").Cursor
	for _, code := range []string{blackbox.CodeCursorAhead, blackbox.CodeRestorePending} {
		status := 409
		if code == blackbox.CodeRestorePending {
			status = 503
		}
		h.feed.Errors = []testdb.FeedError{{Status: status, Code: code, RetryAfter: 7}}
		_, err := h.runner.blackboxStep(ctx, c)
		if retryAfter(err) != 7*time.Second || !blackbox.IsCode(err, code) {
			t.Errorf("%s: %v", code, err)
		}
		if got := h.state(t, domain.SourceBlackbox, "feed").Cursor; got != cur {
			t.Errorf("%s moved the cursor to %q", code, got)
		}
	}
	h.feed.Errors = []testdb.FeedError{{Status: 400, Code: blackbox.CodeInvalidCursor}}
	if _, err := h.runner.blackboxStep(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := h.state(t, domain.SourceBlackbox, "feed").Cursor; got != "" {
		t.Errorf("invalid_cursor kept %q", got)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE kind = 'cursor_refused'`); n != 1 {
		t.Errorf("cursor_refused gaps: %d", n)
	}
	// A retention gap on a first read is recorded once.
	h.feed.RetentionGap = true
	for i := 0; i < 2; i++ {
		if _, err := h.runner.blackboxStep(ctx, c); err != nil {
			t.Fatal(err)
		}
		_, _ = h.db.Store.Write.Exec(ctx, `UPDATE tide.source_state SET cursor = NULL WHERE source = 'blackbox' AND partition = 'feed'`)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE kind = 'retention_gap_possible'`); n != 1 {
		t.Errorf("retention gaps: %d", n)
	}
}

// A source that recovers no longer reports the error it was retrying, stored or at runtime.
func TestRecoveryClearsTheLastError(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	c := h.sources().Blackbox
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	outage := errors.New("Blackbox: can't reach the feed")
	var seen struct {
		stored, runtime string
		state           string
	}
	steps := 0
	err := h.runner.loop(ctx, domain.SourceBlackbox, domain.SourceBlackbox, "feed", time.Millisecond, time.Millisecond, func(ctx context.Context) (time.Duration, error) {
		steps++
		switch steps {
		case 1: // the first read creates the stored state
			return h.runner.blackboxStep(ctx, c)
		case 2:
			return 0, outage
		case 3:
			seen.stored = h.state(t, domain.SourceBlackbox, "feed").LastError
			for _, r := range h.runner.Health.Sources() {
				if r.Name == domain.SourceBlackbox {
					seen.runtime, seen.state = r.LastError, r.State
				}
			}
			return h.runner.blackboxStep(ctx, c)
		}
		cancel()
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen.stored != outage.Error() || seen.runtime != outage.Error() || seen.state != "degraded" {
		t.Fatalf("while failing: stored %q, runtime %q, state %q", seen.stored, seen.runtime, seen.state)
	}
	if st := h.state(t, domain.SourceBlackbox, "feed"); st.LastError != "" || st.Failures != 0 {
		t.Errorf("stored after recovery: last_error %q, consecutive failures %d", st.LastError, st.Failures)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.source_state WHERE source = 'blackbox' AND partition = 'feed' AND last_error_at IS NOT NULL AND failures = 1`); n != 1 {
		t.Error("the time of the last error and the failure count should stay")
	}
	for _, r := range h.runner.Health.Sources() {
		if r.Name == domain.SourceBlackbox {
			if r.LastError != "" || r.Retries != 0 || r.LastErrorAt == nil || r.Failed != 1 {
				t.Errorf("runtime after recovery: last_error %q, retries %d, last_error_at %v, failed %d", r.LastError, r.Retries, r.LastErrorAt, r.Failed)
			}
		}
	}
}

func TestBlackboxGapsCopied(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	c := "example-web-site"
	h.feed.Gaps = []blackbox.Gap{
		{Kind: "dropped", Container: &c, From: testdb.JourneyDay.Add(11 * time.Hour), To: testdb.JourneyDay.Add(11*time.Hour + 5*time.Minute), Detail: "buffer full", NotedAt: testdb.JourneyNow},
		{Kind: "possible_loss", From: testdb.JourneyDay.Add(12 * time.Hour), To: testdb.JourneyDay.Add(12*time.Hour + time.Minute), Detail: "restart", NotedAt: testdb.JourneyNow},
	}
	src := Sources{Blackbox: h.sources().Blackbox}
	for round := 0; round < 2; round++ {
		h.runUntil(t, src, func() bool { return h.state(t, domain.SourceBlackbox, "gaps").WindowEnd != nil })
		_, _ = h.db.Store.Write.Exec(context.Background(), `UPDATE tide.source_state SET window_end = NULL WHERE partition = 'gaps'`)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE source = 'blackbox' AND partition = 'docker'`); n != 2 {
		t.Errorf("gaps: %d (copied twice, kept once each)", n)
	}
}

func TestAccessPaginationAndRateLimit(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Cloudflare.Access.PerPage = 1
	h.cf.mu.Lock()
	h.cf.failStatus, h.cf.failCount = 429, 1
	h.cf.mu.Unlock()
	start := time.Now()
	h.runUntil(t, Sources{Access: cloudflare.New(h.cf.URL, "t")}, func() bool {
		ac := h.state(t, domain.SourceAccess, "account")
		return ac.WindowEnd != nil && ac.WindowEnd.Equal(testdb.JourneyNow.Add(-time.Minute))
	})
	if time.Since(start) < time.Second {
		t.Error("the worker didn't wait out Retry-After")
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'auth'`); n != 2 {
		t.Errorf("auth events: %d", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps`); n != 0 {
		t.Errorf("gaps: %d", n)
	}
}

func TestAccessRepeatedPagesRecordAGap(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Cloudflare.Access.PerPage = 1
	h.cf.ignorePage = true
	// Both decisions fall in one window, so page 2 repeating page 1 is noticed.
	h.cf.access = []cloudflare.AccessEvent{testdb.JourneyAccess()[0], testdb.JourneyAccess()[0]}
	h.cf.access[1].CreatedAt = h.cf.access[0].CreatedAt.Add(time.Second)
	h.runUntil(t, Sources{Access: cloudflare.New(h.cf.URL, "t")}, func() bool {
		ac := h.state(t, domain.SourceAccess, "account")
		return ac.WindowEnd != nil && ac.WindowEnd.Equal(testdb.JourneyNow.Add(-time.Minute))
	})
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE source = 'cloudflare_access' AND kind = 'page_limit'`); n < 1 {
		t.Error("repeated pages weren't recorded as a gap")
	}
}

func TestSecuritySaturationSplitsAndRecords(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Cloudflare.Security.Limit = 2
	base := testdb.JourneySecurity()[0]
	var evs []cloudflare.SecurityEvent
	// Three events in one second: no split can bring that under the limit.
	for i := 0; i < 3; i++ {
		e := base
		e.RuleID = "rule-" + strconv.Itoa(i)
		evs = append(evs, e)
	}
	// And two more in the same hour, which a split separates.
	for i, m := range []int{20, 40} {
		e := base
		e.Datetime = base.Datetime.Add(time.Duration(m) * time.Minute)
		e.RuleID = "late-" + strconv.Itoa(i)
		evs = append(evs, e)
	}
	h.cf.security = evs
	h.runUntil(t, Sources{Security: cloudflare.New(h.cf.URL, "t")}, func() bool {
		sc := h.state(t, domain.SourceSecurity, "zone-test")
		return sc.WindowEnd != nil && sc.WindowEnd.Equal(testdb.JourneyNow.Add(-2*time.Minute))
	})
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.gaps WHERE source = 'cloudflare_security' AND kind = 'saturated'`); n < 1 {
		t.Error("a saturated second wasn't recorded")
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'security' AND rule_id LIKE 'late-%'`); n != 2 {
		t.Errorf("events after splitting: %d", n)
	}
	if h.runner.quotaUse() == 0 {
		t.Error("GraphQL calls aren't counted for the quota")
	}
}

func TestReaderCannotReadAddresses(t *testing.T) {
	h := journey(t)
	ctx := context.Background()
	var n int
	if err := h.db.Store.Read.QueryRow(ctx, `SELECT count(*) FROM tide.observation_ips`).Scan(&n); err == nil {
		t.Fatal("tide_reader read observation_ips")
	}
	if err := h.db.Store.Read.QueryRow(ctx, `SELECT count(*) FROM tide.suppressions`).Scan(&n); err == nil {
		t.Fatal("tide_reader read suppressions")
	}
	if _, err := h.db.Store.Read.Exec(ctx, `DELETE FROM tide.events`); err == nil {
		t.Fatal("tide_reader deleted")
	}
	if err := h.db.Store.Read.QueryRow(ctx, `SELECT count(*) FROM tide.events`).Scan(&n); err != nil || n != 28 {
		t.Fatalf("reader: %d %v", n, err)
	}
	// No IP is stored anywhere but the two address tables.
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events e WHERE row_to_json(e)::text LIKE '%203.0.113%' OR row_to_json(e)::text LIKE '%2001:db8%'`); n != 0 {
		t.Errorf("%d events hold an address", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.observations o WHERE row_to_json(o)::text LIKE '%203.0.113%'`); n != 0 {
		t.Errorf("%d observations hold an address", n)
	}
}

func TestEpochBoundarySplitsVisitors(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	_, end := domain.EpochBounds(domain.EpochOf(testdb.JourneyDay))
	b := testdb.JourneyFeed()[0][0]
	r1, r2 := b, b
	r1.TS, r2.TS = end.Add(-5*time.Minute), end.Add(5*time.Minute)
	r2.ID = 99
	r2.Attrs = []byte(`{"schema_version":1,"event":"http","action":"request","host":"personal.example.com","method":"GET","path":"/",
		"status":200,"content_type":"text/html","client_ip":"203.0.113.7"}`)
	var obs []domain.Observation
	for _, r := range []blackbox.Record{r1, r2} {
		o, v, reason := h.runner.Norm.Blackbox(r, testdb.JourneyEpoch)
		if v != Accepted {
			t.Fatal(reason)
		}
		obs = append(obs, o)
	}
	err := h.db.Store.InBatch(context.Background(), h.runner.Generation, func(tx pgx.Tx) error {
		_, err := h.runner.Proc.Apply(context.Background(), tx, obs)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := scalar[int64](t, h, `SELECT count(DISTINCT epoch) FROM tide.visitors`); n != 2 {
		t.Errorf("visitor windows: %d", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.sessions`); n != 2 {
		t.Errorf("a session crossed the window: %d sessions", n)
	}
}
