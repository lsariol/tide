package ingest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/blackbox"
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

func TestUnclassifiedClientsKeepOutOfBrowserSessions(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	base := testdb.JourneyFeed()[0][0]
	at := testdb.JourneyDay.Add(9 * time.Hour)
	request := func(id int64, minute int, ua string) blackbox.Record {
		r := base
		r.ID, r.TS = id, at.Add(time.Duration(minute)*time.Minute)
		agent := ""
		if ua != "" {
			agent = `,"user_agent":"` + ua + `"`
		}
		r.Attrs = []byte(`{"schema_version":1,"event":"http","action":"request","host":"personal.example.com","method":"GET",
			"path":"/p` + string(rune('a'+minute)) + `","status":200,"content_type":"text/html","client_ip":"203.0.113.7"` + agent + `}`)
		return r
	}
	recs := []blackbox.Record{
		request(201, 0, "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"),
		request(202, 1, "SomeApp/2.1"),
		request(203, 2, ""),
		request(204, 3, "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"),
	}
	var obs []domain.Observation
	for _, r := range recs {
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
	// The browser's two pages are one session; the app and the line without a client are another.
	got := map[string]int64{}
	rows, err := h.db.Store.Write.Query(context.Background(), `SELECT client_group || '/' || traffic_class, page_views FROM tide.sessions`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var pv int64
		if err := rows.Scan(&k, &pv); err != nil {
			t.Fatal(err)
		}
		got[k] = pv
	}
	rows.Close()
	if len(got) != 2 || got["h/browser"] != 2 || got["u/other"] != 2 {
		t.Errorf("sessions (group/class: page views): %v", got)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE ua_class = 'unknown' AND client_basis = 'none'`); n != 1 {
		t.Errorf("a canonical request without a User-Agent: %d with basis none", n)
	}
}

func TestEdgeExclusionsAndHostsFollowTheirOwners(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	// A tool's hostname, labelled operational-only.
	h.exec(t, `INSERT INTO tide.projects (id, name, origin) VALUES ('tool', 'tool', 'sonar')`)
	h.exec(t, `INSERT INTO tide.host_owners (host, since, project_id, analytics, origin) VALUES ('tool.example.com', '-infinity', 'tool', 'operational-only', 'sonar')`)
	ff := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	hour := testdb.JourneyDay.Add(12 * time.Hour)
	g := func(host, ua, path string, n int64) cloudflare.EdgeGroup {
		return cloudflare.EdgeGroup{Hour: hour, Host: host, UserAgent: ua, Path: path, Status: 200, CacheStatus: "hit", Count: n, SampleInterval: 1}
	}
	groups := []cloudflare.EdgeGroup{
		g("personal.example.com", "Sonar/0.3", "/", 100),
		g("personal.example.com", ff, "/healthz", 20),
		g("tool.example.com", ff, "/", 7),
		g("www.personal.example.com", ff, "/", 3),
		g("unknown.example.com", ff, "/", 2),
	}
	ctx := context.Background()
	store := func(rules domain.Rules) {
		err := h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
			_, err := StoreEdge(ctx, tx, rules, "zone-test", hour, hour.Add(time.Hour), groups)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	store(RulesFrom(h.cfg))
	rows := func() map[string]string {
		out := map[string]string{}
		rs, err := h.db.Store.Write.Query(ctx, `SELECT host || ' ' || COALESCE(path, ''), excluded::text || '/' || COALESCE(exclusion, '-') || '/' ||
			COALESCE(project_id, '-') FROM tide.edge_traffic`)
		if err != nil {
			t.Fatal(err)
		}
		for rs.Next() {
			var k, v string
			if err := rs.Scan(&k, &v); err != nil {
				t.Fatal(err)
			}
			out[k] = v
		}
		rs.Close()
		return out
	}
	want := map[string]string{
		"personal.example.com /":        "true/user_agent/personal-site",
		"personal.example.com /healthz": "true/path/personal-site",
		"tool.example.com /":            "true/host/tool",
		"www.personal.example.com /":    "false/-/personal-site",
		"unknown.example.com /":         "false/-/-",
	}
	if got := rows(); len(got) != len(want) {
		t.Fatalf("rows: %v", got)
	} else {
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s: %s, want %s", k, got[k], w)
			}
		}
	}

	// Rows from before reasons were kept, and the tool relabelled audience: a rebuild gives the old
	// rows their reasons and counts the tool's host again.
	h.exec(t, `UPDATE tide.edge_traffic SET exclusion = NULL WHERE exclusion <> 'host'`)
	h.exec(t, `UPDATE tide.host_owners SET analytics = 'audience' WHERE host = 'tool.example.com'`)
	err := h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
		n, err := RefreshEdge(ctx, tx, RulesFrom(h.cfg), nil)
		if n != 3 {
			t.Errorf("rows changed: %d, want 3", n)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want["tool.example.com /"] = "false/-/tool"
	got := rows()
	for k, w := range want {
		if got[k] != w {
			t.Errorf("after the rebuild, %s: %s, want %s", k, got[k], w)
		}
	}
}

// apply derives records as the feed would deliver them, in one batch.
func (h *harness) apply(t *testing.T, recs []blackbox.Record) {
	t.Helper()
	var obs []domain.Observation
	for _, r := range recs {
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
}

func TestBrowserSessionsThatProbeOrRaceCountAsAutomated(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	base := testdb.JourneyFeed()[0][0]
	start := testdb.JourneyDay.Add(9 * time.Hour)
	ff := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	id := int64(300)
	request := func(ip string, after time.Duration, path string, status int) blackbox.Record {
		id++
		r := base
		r.ID, r.TS = id, start.Add(after)
		r.Attrs = []byte(fmt.Sprintf(`{"schema_version":1,"event":"http","action":"request","host":"personal.example.com","method":"GET",
			"path":%q,"status":%d,"content_type":"text/html","client_ip":%q,"user_agent":%q}`, path, status, ip, ff))
		return r
	}
	const prober, racer, reader = "203.0.113.21", "203.0.113.22", "203.0.113.23"
	recs := []blackbox.Record{
		request(prober, 0, "/", 200),
		request(prober, 2*time.Second, "/.env", 404),
		request(prober, 3*time.Second, "/wp-login.php", 404),
		// A person who mistypes an address is still a person.
		request(reader, 0, "/", 200),
		request(reader, time.Minute, "/abuot", 404),
		request(reader, 2*time.Minute, "/about", 200),
	}
	for i := 0; i < 25; i++ {
		recs = append(recs, request(racer, time.Duration(i)*700*time.Millisecond, fmt.Sprintf("/p/%d", i), 200))
	}
	h.apply(t, recs)

	session := func(ip string) (class, automation string) {
		t.Helper()
		if err := h.db.Store.Write.QueryRow(context.Background(), `SELECT traffic_class, COALESCE(automation, '') FROM tide.sessions
			WHERE visitor_id = $1`, visitorOf(ip)).Scan(&class, &automation); err != nil {
			t.Fatalf("session of %s: %v", ip, err)
		}
		return class, automation
	}
	for ip, want := range map[string][2]string{prober: {"automated", "probe"}, racer: {"automated", "rapid"}, reader: {"browser", ""}} {
		if c, a := session(ip); c != want[0] || a != want[1] {
			t.Errorf("%s: session %s/%q, want %s/%q", ip, c, a, want[0], want[1])
		}
	}
	// Every request of a flagged session counts as automated, under its own category; the person's stay browser requests.
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE visitor_id = ANY($1) AND (ua_class <> 'automated'
		OR agent_category <> 'undeclared_automation' OR automation IS NULL)`, []string{visitorOf(prober), visitorOf(racer)}); n != 0 {
		t.Errorf("%d requests of flagged sessions not marked automated", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE visitor_id = $1 AND ua_class = 'browser' AND automation IS NULL`,
		visitorOf(reader)); n != 3 {
		t.Errorf("reader's browser requests: %d", n)
	}

	// A request arriving later joins the flagged session and is marked too.
	h.apply(t, []blackbox.Record{request(prober, 10*time.Second, "/contact", 200)})
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE visitor_id = $1 AND automation = 'probe'`, visitorOf(prober)); n != 4 {
		t.Errorf("prober's marked requests after a late one: %d", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.sessions WHERE visitor_id = $1`, visitorOf(prober)); n != 1 {
		t.Errorf("prober's sessions: %d", n)
	}

	// Deriving everything again gives the same verdicts.
	want := snapshot(t, h)
	h.rederive(t)
	if got := snapshot(t, h); got != want {
		t.Errorf("a rebuild changed the verdicts:\nwant %s\ngot  %s", want, got)
	}
}
