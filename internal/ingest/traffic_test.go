package ingest

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/source/ranges"
	"github.com/lsariol/tide/internal/testdb"
)

func (h *harness) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := h.db.Store.Write.Exec(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// rederive derives every stored observation again, as a rebuild does.
func (h *harness) rederive(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	err := h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
		obs, err := ReadObservations(ctx, tx, 0, 1000)
		if err != nil {
			return err
		}
		return h.runner.Proc.Reprocess(ctx, tx, obs)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHistoryClassifiesOlderRecords(t *testing.T) {
	h := journey(t)
	want := snapshot(t, h)
	// As the previous release stored them: a class without a token or rules version, crawlers as "bot".
	h.exec(t, `UPDATE tide.observations SET ua_version = NULL, ua_token = NULL,
		ua_class = CASE WHEN ua_class = 'automated' THEN 'bot' ELSE ua_class END WHERE source = 'blackbox'`)
	h.rederive(t)
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE agent_id IS NOT NULL OR agent_token IS NOT NULL`); n != 0 {
		t.Fatalf("%d events name an agent before the history pass", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE ua_class = 'automated' AND client_basis = 'historical'`); n != 6 {
		t.Fatalf("stored crawlers before the history pass: %d", n)
	}

	h.cfg.Blackbox.History = true
	h.runUntil(t, Sources{Blackbox: h.sources().Blackbox}, func() bool {
		return h.state(t, domain.SourceBlackbox, "history").BackfillDone
	})
	if got := snapshot(t, h); got != want {
		t.Errorf("the history pass didn't restore what a fresh read derives:\nwant %s\ngot  %s", want, got)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'http' AND NOT legacy AND client_basis <> 'user_agent'`); n != 0 {
		t.Errorf("%d requests still classified from history only", n)
	}
	// The legacy line carries no User-Agent: it stays as it was.
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.observations WHERE project_alias = 'legacy-web' AND ua_version IS NULL`); n != 1 {
		t.Errorf("legacy line: %d", n)
	}
	var from, to, done *time.Time
	if err := h.db.Store.Write.QueryRow(context.Background(), `SELECT backfill_from, backfill_to, backfill_done_at FROM tide.source_state
		WHERE source = 'blackbox' AND partition = 'history'`).Scan(&from, &to, &done); err != nil {
		t.Fatal(err)
	}
	if from == nil || to == nil || done == nil || !from.Equal(testdb.JourneyDay.Add(12*time.Hour)) {
		t.Errorf("backfill %v %v %v", from, to, done)
	}
	// The live feed's position didn't move.
	if st := h.state(t, domain.SourceBlackbox, "feed"); st.Cursor != h.feed.Final() {
		t.Errorf("feed cursor %q", st.Cursor)
	}
}

// listServer answers OpenAI's GPTBot list with the journey's range, and every other list with 404.
type listServer struct{ gptbot string }

func (s listServer) RoundTrip(r *http.Request) (*http.Response, error) {
	body, status := `{"error":"not here"}`, http.StatusNotFound
	if l := r.URL.String(); l == listURL("openai-gptbot") {
		body, status = `{"creationTime":"2026-03-01T00:00:00Z","prefixes":[{"ipv4Prefix":"`+s.gptbot+`"}]}`, http.StatusOK
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func listURL(id string) string {
	for _, l := range domain.RangeLists {
		if l.ID == id {
			return l.URL
		}
	}
	return ""
}

func TestVerificationLoadsListsAndVerifiesWaitingRequests(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.runner.Proc.SetRanges(domain.Ranges{})
	h.runUntil(t, Sources{Blackbox: h.sources().Blackbox}, func() bool {
		return h.state(t, domain.SourceBlackbox, "feed").Cursor == h.feed.Final()
	})
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE agent_id = 'gptbot' AND agent_verification = 'unverified'`); n != 4 {
		t.Fatalf("GPTBot requests waiting for the list: %d", n)
	}

	client := &ranges.Client{HTTP: &http.Client{Transport: listServer{gptbot: testdb.JourneyRanges}}}
	h.runUntil(t, Sources{Ranges: client}, func() bool {
		var n int64
		_ = h.db.Store.Write.QueryRow(context.Background(), `SELECT count(*) FROM tide.source_state WHERE source = 'verification'
			AND (last_success_at IS NOT NULL OR consecutive_failures > 0)`).Scan(&n)
		return n == int64(len(domain.RangeLists))
	})
	checks := []struct {
		name string
		q    string
		want int64
	}{
		{"verified", `SELECT count(*) FROM tide.events WHERE agent_id = 'gptbot' AND agent_verification = 'verified'`, 3},
		{"impersonator", `SELECT count(*) FROM tide.events WHERE agent_id = 'gptbot' AND agent_verification = 'failed'`, 1},
		{"stored list", `SELECT count(*) FROM tide.agent_ranges WHERE list_id = 'openai-gptbot'`, 1},
		{"loaded", `SELECT count(*) FROM tide.source_state WHERE source = 'verification' AND partition = 'openai-gptbot' AND coverage = 'loaded'`, 1},
		{"failed lists", `SELECT count(*) FROM tide.source_state WHERE source = 'verification' AND consecutive_failures > 0 AND last_error LIKE '%answered 404%'`,
			int64(len(domain.RangeLists) - 1)},
	}
	for _, c := range checks {
		if got := scalar[int64](t, h, c.q); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if r := h.runner.Proc.Ranges(); len(r["openai-gptbot"]) != 1 {
		t.Errorf("ranges in use: %v", r)
	}
	var note string
	for _, s := range h.runner.Health.Sources() {
		if s.Name == VerificationWorker {
			note = s.Note
		}
	}
	if !strings.Contains(note, "address lists failed") {
		t.Errorf("health note %q", note)
	}

	// A restart reads the stored list before fetching anything.
	h.runner.Proc = NewProcessor(h.cfg, testdb.JourneyKey)
	if err := h.runner.LoadRanges(context.Background()); err != nil || len(h.runner.Proc.Ranges()["openai-gptbot"]) != 1 {
		t.Fatalf("stored lists after a restart: %v %v", h.runner.Proc.Ranges(), err)
	}
}

func TestEdgeSaturationDropsPathsThenTruncates(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Cloudflare.Edge.Limit = 2
	at := func(hh int) time.Time { return testdb.JourneyDay.Add(time.Duration(hh) * time.Hour) }
	ff := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	h.cf.edge = []cloudflare.EdgeGroup{
		// 12:00: three paths of one group; without paths they fit.
		{Hour: at(12), Host: "www.example.com", UserAgent: ff, Path: "/", Status: 200, CacheStatus: "hit", Count: 10, Bytes: 100, SampleInterval: 1},
		{Hour: at(12), Host: "www.example.com", UserAgent: ff, Path: "/docs", Status: 200, CacheStatus: "hit", Count: 5, Bytes: 50, SampleInterval: 1},
		{Hour: at(12), Host: "www.example.com", UserAgent: ff, Path: "/guide", Status: 200, CacheStatus: "hit", Count: 1, Bytes: 10, SampleInterval: 1},
		// 13:00: three groups that differ by more than the path: the smallest isn't read.
		{Hour: at(13), Host: "www.example.com", UserAgent: ff, Path: "/", Status: 200, CacheStatus: "hit", Count: 9, Bytes: 90, SampleInterval: 1},
		{Hour: at(13), Host: "www.example.com", UserAgent: "curl/8.5.0", Path: "/", Status: 200, CacheStatus: "miss", Count: 7, Bytes: 70, SampleInterval: 1},
		{Hour: at(13), Host: "www.example.com", UserAgent: ff, Path: "/", Status: 404, CacheStatus: "miss", Count: 1, Bytes: 1, SampleInterval: 1},
		{Hour: at(14), Host: "www.example.com", UserAgent: ff, Path: "/docs", Status: 200, CacheStatus: "hit", Count: 4, Bytes: 40, SampleInterval: 2},
	}
	h.runUntil(t, Sources{Edge: cloudflare.New(h.cf.URL, "t")}, func() bool {
		st := h.state(t, domain.SourceEdge, "zone-test")
		return st.WindowEnd != nil && st.WindowEnd.Equal(testdb.JourneyNow)
	})
	checks := []struct {
		name string
		q    string
		want int64
	}{
		{"paths dropped", `SELECT count(*) FROM tide.gaps WHERE source = 'cloudflare_edge' AND kind = 'paths_dropped' AND from_ts = '2026-03-02T12:00:00Z'`, 1},
		{"truncated", `SELECT count(*) FROM tide.gaps WHERE source = 'cloudflare_edge' AND kind = 'truncated' AND from_ts = '2026-03-02T13:00:00Z'`, 1},
		{"12:00 without paths", `SELECT count(*) FROM tide.edge_traffic WHERE hour = '2026-03-02T12:00:00Z' AND path IS NULL AND requests = 16`, 1},
		{"13:00 largest two", `SELECT sum(requests) FROM tide.edge_traffic WHERE hour = '2026-03-02T13:00:00Z'`, 16},
		{"13:00 curl", `SELECT count(*) FROM tide.edge_traffic WHERE hour = '2026-03-02T13:00:00Z' AND ua_class = 'automated' AND agent_id = 'curl'`, 1},
		{"14:00 with its path", `SELECT count(*) FROM tide.edge_traffic WHERE hour = '2026-03-02T14:00:00Z' AND path = '/docs' AND sample_interval = 2`, 1},
		{"no User-Agent kept", `SELECT count(*) FROM tide.edge_traffic WHERE ua_token LIKE '%Mozilla%'`, 0},
		{"no edge events", `SELECT count(*) FROM tide.events`, 0},
	}
	for _, c := range checks {
		if got := scalar[int64](t, h, c.q); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}

	// A later read replaces the hours it covers rather than adding to them.
	h.cf.mu.Lock()
	h.cf.edge[6].Count = 6
	h.cf.mu.Unlock()
	h.exec(t, `UPDATE tide.source_state SET window_end = $1 WHERE source = 'cloudflare_edge'`, at(14))
	h.runUntil(t, Sources{Edge: cloudflare.New(h.cf.URL, "t")}, func() bool {
		return scalar[int64](t, h, `SELECT COALESCE(sum(requests), 0) FROM tide.edge_traffic WHERE hour = '2026-03-02T14:00:00Z'`) == 6
	})
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.edge_traffic WHERE hour = '2026-03-02T14:00:00Z'`); n != 1 {
		t.Errorf("14:00 rows after a second read: %d", n)
	}
}
