package api

import (
	"context"
	"testing"
	"time"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/testdb"
)

// Engagement's figures are in their own units and agree with each other: every engaged session has
// one acquisition source and one landing page, and a visitor counts once however many pages they read.
func TestEngagementFiguresAgree(t *testing.T) {
	j := newJourneyAPI(t)
	for _, q := range []string{day, "project=example-site&" + day, "project=personal-site&" + day} {
		_, o, _ := j.get(t, "/v1/overview?"+q, vistaToken)
		_, r, _ := j.get(t, "/v1/referrals?"+q, vistaToken)
		eng := dig(o, "data", "engagement")
		sessions, pages := num(eng, "sessions_started", "current"), num(eng, "page_views", "current")
		var sources, landings float64
		for _, k := range []string{"external_referrers", "internal_referrers"} {
			for _, x := range dig(r, "data", k).([]any) {
				sources += num(x, "count")
			}
		}
		sources += num(r, "data", "direct_or_unknown_sessions")
		for _, x := range dig(r, "data", "landing_pages").([]any) {
			landings += num(x, "sessions")
		}
		if sources != sessions || landings != sessions {
			t.Errorf("%s: %v sessions, %v by acquisition source, %v by landing page", q, sessions, sources, landings)
		}
		if sessions > pages || sessions == 0 {
			t.Errorf("%s: %v sessions for %v page views", q, sessions, pages)
		}
	}
	// The audience counts visitors, never requests: one visitor with two browsers counts under each.
	_, tr, _ := j.get(t, "/v1/traffic?"+day+"&bucket=hour", vistaToken)
	var browsers float64
	for _, x := range dig(tr, "data", "audience", "browsers").([]any) {
		browsers += num(x, "count")
	}
	if browsers < 4 || browsers > 5 {
		t.Errorf("audience browsers sum to %v visitors: %v", browsers, dig(tr, "data", "audience"))
	}
	// A failed request isn't a page view: B's 404 leaves one page view in their session (begun by an Access sign-in at 12:40).
	_, b, _ := j.get(t, "/v1/overview?from=2026-03-02T12:40:00Z&to=2026-03-02T12:42:00Z", vistaToken)
	if num(b, "data", "engagement", "page_views", "current") != 1 || num(b, "data", "engagement", "sessions_started", "current") != 1 {
		t.Errorf("B's minute: %v", dig(b, "data", "engagement"))
	}
}

// A referrer on one of Spark's own hosts is internal, never an external referrer.
func TestOwnHostsAreInternalReferrers(t *testing.T) {
	j := newJourneyAPIWith(t, func(e *analytics.Engine) { e.OwnHosts = []string{"search.example.net"} })
	_, r, _ := j.get(t, "/v1/referrals?"+day, vistaToken)
	ext, in := dig(r, "data", "external_referrers").([]any), dig(r, "data", "internal_referrers").([]any)
	if len(ext) != 1 || dig(ext[0], "name") != "chatgpt.com" {
		t.Errorf("external: %v", ext)
	}
	if len(in) != 1 || dig(in[0], "name") != "search.example.net" || num(in[0], "count") != 1 {
		t.Errorf("internal: %v", in)
	}
}

// Gaps count only where they bear on the answer: not in an ignored project's containers, and for one
// project only in its own.
func TestGapsFollowTheAnswersScope(t *testing.T) {
	j := newJourneyAPIWith(t, func(e *analytics.Engine) { e.Ignored = []string{"blackbox"} })
	ctx := context.Background()
	gap := func(container *string, fp string) {
		t.Helper()
		if _, err := j.l.DB.Store.Write.Exec(ctx, `INSERT INTO tide.gaps (source, partition, kind, container, from_ts, to_ts, detail, fingerprint)
			VALUES ('blackbox', 'docker', 'dropped', $1, $2, $3, 'buffer full', $4)`, container,
			testdb.JourneyDay.Add(12*time.Hour+30*time.Minute), testdb.JourneyDay.Add(12*time.Hour+31*time.Minute), fp); err != nil {
			t.Fatal(err)
		}
	}
	str := func(s string) *string { return &s }
	afternoon := "from=2026-03-02T12:00:00Z&to=2026-03-02T15:00:00Z"
	coverage := func(q string) (string, int) {
		t.Helper()
		_, m, _ := j.get(t, "/v1/overview?"+q, vistaToken)
		return dig(m, "coverage", "state").(string), len(dig(m, "coverage", "gaps").([]any))
	}
	gap(str("blackbox-api"), "fp-ignored")
	if s, n := coverage(afternoon); s != "complete_within_observed_scope" || n != 0 {
		t.Errorf("a gap in an ignored project's container: %s, %d gaps", s, n)
	}
	gap(str("example-web-site-1"), "fp-example")
	if s, n := coverage(afternoon); s != "partial" || n != 1 {
		t.Errorf("everything, with a gap in example's container: %s, %d gaps", s, n)
	}
	if s, n := coverage("project=personal-site&" + afternoon); n != 0 || s == "partial" {
		t.Errorf("personal-site, with a gap in another project's container: %s, %d gaps", s, n)
	}
	if s, n := coverage("project=example-site&" + afternoon); s != "partial" || n != 1 {
		t.Errorf("example-site, with a gap in its container: %s, %d gaps", s, n)
	}
	// A gap the feed can't place in a container may hold anyone's lines.
	gap(nil, "fp-feed")
	if s, n := coverage("project=personal-site&" + afternoon); s != "partial" || n != 1 {
		t.Errorf("personal-site, with a feed gap: %s, %d gaps", s, n)
	}
}

// A comparison or trend point stands only where the project was measured: requests from its first
// request line, classes and engagement from its first line that recorded the client.
func TestComparisonsRespectInstrumentation(t *testing.T) {
	j := newJourneyAPI(t)
	window := "from=2026-03-02T13:30:00Z&to=2026-03-02T14:30:00Z" // compared with 12:30 to 13:30
	_, ex, _ := j.get(t, "/v1/overview?project=example-site&"+window, vistaToken)
	if dig(ex, "data", "requests", "previous") == nil || dig(ex, "data", "engagement", "page_views", "previous") == nil {
		t.Errorf("example-site was measured throughout the previous hour: %v", dig(ex, "data", "requests"))
	}
	// The legacy project logs requests without their client: its requests compare, its engagement can't.
	_, lg, _ := j.get(t, "/v1/overview?project=legacy-site&"+window, vistaToken)
	if dig(lg, "data", "requests", "previous") == nil || dig(lg, "data", "engagement", "page_views", "previous") != nil ||
		dig(lg, "data", "engagement", "sessions_started", "previous") != nil {
		t.Errorf("legacy-site: requests %v, engagement %v", dig(lg, "data", "requests"), dig(lg, "data", "engagement"))
	}
	// Before example-site's first request (12:09), its comparison is unknown, not zero.
	_, early, _ := j.get(t, "/v1/overview?project=example-site&from=2026-03-02T12:05:00Z&to=2026-03-02T12:10:00Z", vistaToken)
	if dig(early, "data", "requests", "previous") != nil {
		t.Errorf("example-site before its first request: %v", dig(early, "data", "requests"))
	}
	_, tr, _ := j.get(t, "/v1/traffic?project=legacy-site&"+day+"&bucket=hour", vistaToken)
	for _, b := range dig(tr, "data", "buckets").([]any) {
		start, _ := time.Parse(time.RFC3339, dig(b, "start").(string))
		if dig(b, "page_views") != nil || dig(b, "visitors") != nil {
			t.Errorf("legacy-site's %s bucket has engagement: %v", start.Format("15:04"), b)
		}
		if known := !start.Add(time.Hour).Before(testdb.JourneyDay.Add(12*time.Hour + 30*time.Minute)); known != (dig(b, "requests") != nil) {
			t.Errorf("legacy-site's %s bucket: requests %v", start.Format("15:04"), dig(b, "requests"))
		}
	}
}

// A project with no request lines says so: its origin figures are unknown, not zero.
func TestUninstrumentedProjects(t *testing.T) {
	j := newJourneyAPI(t)
	if _, err := j.l.DB.Store.Write.Exec(context.Background(), `INSERT INTO tide.projects (id, name, origin) VALUES ('quiet-app', 'Quiet app', 'config')`); err != nil {
		t.Fatal(err)
	}
	_, p, _ := j.get(t, "/v1/projects/quiet-app?"+day, vistaToken)
	if dig(p, "data", "project", "instrumentation", "state") != "none" || dig(p, "data", "project", "instrumentation", "requests_from") != nil {
		t.Errorf("instrumentation: %v", dig(p, "data", "project", "instrumentation"))
	}
	_, o, _ := j.get(t, "/v1/overview?project=quiet-app&"+day, vistaToken)
	found := false
	for _, n := range dig(o, "coverage", "notes").([]any) {
		found = found || n == "the project has no request lines Tide can count: its origin figures are unknown, not zero; Cloudflare's edge estimates still cover its hosts"
	}
	if !found || dig(o, "data", "requests", "previous") != nil {
		t.Errorf("coverage notes %v, requests %v", dig(o, "coverage", "notes"), dig(o, "data", "requests"))
	}
	for id, want := range map[string]string{"example-site": "canonical", "legacy-site": "legacy"} {
		_, m, _ := j.get(t, "/v1/projects/"+id+"?"+day, vistaToken)
		if got := dig(m, "data", "project", "instrumentation", "state"); got != want {
			t.Errorf("%s: %v, want %s", id, got, want)
		}
	}
}

// Storage growth needs a week: from the daily samples once they span one, else from the rows the last
// week of data added, else none.
func TestStorageGrowthNeedsAWeek(t *testing.T) {
	j := newJourneyAPI(t)
	ctx := context.Background()
	storage := func(now time.Time) analytics.Storage {
		t.Helper()
		e := &analytics.Engine{DB: j.l.DB.Store.Read, Now: func() time.Time { return now }, Sources: journeySources}
		s, err := e.Storage(ctx, config.Default().Storage)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sample := func(at time.Time, bytes int64) {
		t.Helper()
		if _, err := j.l.DB.Store.Write.Exec(ctx, `INSERT INTO tide.storage_samples (sampled_at, database_bytes, categories, counts)
			VALUES ($1, $2, '{}', '{}')`, at, bytes); err != nil {
			t.Fatal(err)
		}
	}
	// Two days of samples, the first holding a whole backfill: no rate from them.
	sample(testdb.JourneyNow.Add(-24*time.Hour), 10e6)
	sample(testdb.JourneyNow, 30e6)
	if s := storage(testdb.JourneyNow); s.GrowthBasis != "none" || s.GrowthPerDay != nil || s.DaysToWarn != nil {
		t.Errorf("a day of data: %s %v", s.GrowthBasis, s.GrowthPerDay)
	}
	later := testdb.JourneyNow.Add(8 * 24 * time.Hour)
	if s := storage(later); s.GrowthBasis != "stored_data" || s.GrowthPerDay == nil || *s.GrowthPerDay != 0 {
		t.Errorf("a quiet week after the data: %s %v", s.GrowthBasis, s.GrowthPerDay)
	}
	sample(later, 37e6)
	if s := storage(later); s.GrowthBasis != "samples" || s.GrowthPerDay == nil || *s.GrowthPerDay != 3e6 {
		t.Errorf("samples over 9 days: %s %v", s.GrowthBasis, s.GrowthPerDay)
	}
}

// The failing paths account for every 4xx and 5xx in status_classes, static files included, which
// the most requested paths leave out.
func TestFailingRoutesExplainTheErrors(t *testing.T) {
	j := newJourneyAPI(t)
	tag, err := j.l.DB.Store.Write.Exec(context.Background(), `UPDATE tide.events SET static = true, path = '/app.js', route = NULL, status = 502, is_page_view = false
		WHERE id = (SELECT id FROM tide.events WHERE kind = 'http' AND excluded IS NULL AND status = 200 AND host = 'www.example.com' ORDER BY id LIMIT 1)`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("making a static file fail: %v (%d rows)", err, tag.RowsAffected())
	}
	_, tr, _ := j.get(t, "/v1/traffic?"+day+"&bucket=hour", vistaToken)
	classes := map[string]float64{}
	for _, x := range dig(tr, "data", "status_classes").([]any) {
		classes[dig(x, "name").(string)] = num(x, "count")
	}
	failing := dig(tr, "data", "top_failing_routes").([]any)
	var c4, c5 float64
	for _, x := range failing {
		c4, c5 = c4+num(x, "responses_4xx"), c5+num(x, "responses_5xx")
		if num(x, "responses_4xx")+num(x, "responses_5xx") > num(x, "requests") {
			t.Errorf("more errors than requests: %v", x)
		}
	}
	if c4 != classes["4xx"] || c5 != classes["5xx"] || c5 != 2 {
		t.Errorf("failing paths: %v 4xx and %v 5xx; status classes: %v", c4, c5, classes)
	}
	if len(failing) == 0 || dig(failing[0], "path") != "/app.js" {
		t.Errorf("the static file should lead, its 5xx tied with /docs and its path first: %v", failing)
	}
	for _, x := range dig(tr, "data", "top_routes").([]any) {
		if dig(x, "path") == "/app.js" {
			t.Errorf("a static file among the most requested paths: %v", x)
		}
	}
}
