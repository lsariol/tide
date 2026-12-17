package maintenance

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/store"
	"github.com/lsariol/tide/internal/testdb"
	"github.com/lsariol/tide/internal/testjourney"
)

func derived(t *testing.T, l *testjourney.Loaded) string {
	t.Helper()
	var a, b, c string
	err := l.DB.Store.Write.QueryRow(context.Background(), `SELECT
		COALESCE((SELECT json_agg(e ORDER BY e.id) FROM (SELECT id, seq, kind, occurred_at, project_id, host, path, visitor_id, session_id,
		   is_page_view, meaningful, excluded, related_event_id, status, ua_class, agent_id, agent_verification, referrer_service
		   FROM tide.events) e)::text, ''),
		COALESCE((SELECT json_agg(s ORDER BY s.id) FROM tide.sessions s)::text, ''),
		COALESCE((SELECT json_agg(v ORDER BY v.id) FROM (SELECT id, epoch, first_seen, last_seen, events, page_views, sessions FROM tide.visitors) v)::text, '')`).
		Scan(&a, &b, &c)
	if err != nil {
		t.Fatal(err)
	}
	return a + "\n" + b + "\n" + c
}

func TestRebuildIsDeterministic(t *testing.T) {
	l := testjourney.Load(t)
	ctx := context.Background()
	before := derived(t, l)

	// A new process, as "tide rebuild" is: it verifies agents against the stored lists, not none.
	r, err := Rebuild(ctx, l.DB.Store, ingest.NewProcessor(l.Cfg, testdb.JourneyKey), false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != "dry-run" || r.Observations != 28 || r.EventsBefore != 28 || r.EventsAfter != 28 || r.EventsAdded+r.EventsRemoved+r.EventsChanged != 0 ||
		r.SessionsAdded+r.SessionsRemoved != 0 || r.VisitorsAfter != 7 {
		t.Errorf("dry run: %+v", r)
	}
	if derived(t, l) != before {
		t.Fatal("a dry run changed data")
	}
	if r, err = Rebuild(ctx, l.DB.Store, l.Proc, true); err != nil || r.EventsChanged != 0 {
		t.Fatalf("apply: %+v %v", r, err)
	}
	if after := derived(t, l); after != before {
		t.Errorf("a rebuild changed derived data:\nbefore %s\nafter  %s", before, after)
	}
	if n := l.Scalar(t, `SELECT count(*) FROM tide.maintenance_runs WHERE kind = 'rebuild' AND mode = 'apply'`); n != 1 {
		t.Errorf("maintenance runs: %d", n)
	}

	// A new mapping: the status host now belongs to the example site. The dry run reports it, and keeps the data.
	cfg := *l.Cfg
	cfg.Projects = append([]config.Project(nil), l.Cfg.Projects...)
	for i := range cfg.Projects {
		switch cfg.Projects[i].ID {
		case "status-site":
			cfg.Projects[i].Aliases, cfg.Projects[i].Hosts = nil, nil
		case "example-site":
			cfg.Projects[i].Aliases = []string{"example-web", "status-web"}
			cfg.Projects[i].Hosts = []string{"www.example.com", "status.example.com"}
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	proc := ingest.NewProcessor(&cfg, testdb.JourneyKey)
	r, err = Rebuild(ctx, l.DB.Store, proc, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.EventsChanged != 3 {
		t.Errorf("remapped events: %+v", r)
	}
	if derived(t, l) != before {
		t.Fatal("a dry run with a new mapping changed data")
	}
}

func TestForgetAndReplay(t *testing.T) {
	l := testjourney.Load(t)
	ctx := context.Background()
	before := derived(t, l)
	ip := netip.MustParseAddr(testdb.IPA)
	a := testjourney.VisitorOf(testdb.IPA)

	r, err := Forget(ctx, l.DB.Store, l.Proc, testdb.JourneyKey, ip, false)
	if err != nil {
		t.Fatal(err)
	}
	// A's 13 events (its script's included) plus the legacy line with A's copied address.
	want := ForgetReport{Mode: "dry-run", Observations: 14, Events: 14, Visitors: 1, Sessions: 3, UnlinkedCustom: 1}
	if r != want {
		t.Errorf("dry run: %+v, want %+v", r, want)
	}
	if derived(t, l) != before || l.Scalar(t, `SELECT count(*) FROM tide.suppressions`) != 0 {
		t.Fatal("a dry run changed data")
	}

	want.Mode = "apply"
	if r, err = Forget(ctx, l.DB.Store, l.Proc, testdb.JourneyKey, ip, true); err != nil || r != want {
		t.Fatalf("apply: %+v %v", r, err)
	}
	checks := map[string]int64{
		`SELECT count(*) FROM tide.observation_ips WHERE ip = '203.0.113.7'`: 0,
		`SELECT count(*) FROM tide.visitor_ips WHERE ip = '203.0.113.7'`:     0,
		`SELECT count(*) FROM tide.visitors WHERE id = '` + a + `'`:          0,
		`SELECT count(*) FROM tide.sessions WHERE visitor_id = '` + a + `'`:  0,
		`SELECT count(*) FROM tide.events WHERE visitor_id = '` + a + `'`:    0,
		`SELECT count(*) FROM tide.visitors`:                                 6,
		`SELECT count(*) FROM tide.sessions`:                                 6,
		`SELECT count(*) FROM tide.events`:                                   28 - 14,
		// The custom event had no address of its own: it stays, linked to nobody.
		`SELECT count(*) FROM tide.events WHERE kind = 'custom' AND visitor_id IS NULL AND related_event_id IS NULL`: 1,
		`SELECT count(*) FROM tide.suppressions WHERE kind = 'ip'`:                                                   1,
	}
	for q, n := range checks {
		if got := l.Scalar(t, q); got != n {
			t.Errorf("%s: %d, want %d", q, got, n)
		}
	}
	after := derived(t, l)
	if strings.Contains(after, a) {
		t.Error("the forgotten visitor's ID remains")
	}

	// Replays of the same records, and of the address under new keys, stay deleted.
	var obs []ingestObservation
	for _, page := range testdb.JourneyFeed() {
		for _, rec := range page {
			if o, v, _ := l.Norm.Blackbox(rec, testdb.JourneyEpoch); v == ingest.Accepted {
				obs = append(obs, o)
			}
		}
	}
	fresh := obs[0]
	fresh.ExternalKey, fresh.Time = "new-epoch:1", testdb.JourneyDay.Add(14*time.Hour+45*time.Minute)
	fresh.ContentFP = "different"
	obs = append(obs, fresh)
	res := l.Apply(t, obs)
	if res.Accepted != 0 || res.Suppressed != 13 {
		t.Errorf("replay: %+v", res)
	}
	if derived(t, l) != after {
		t.Error("a replay brought deleted data back")
	}
	if n := l.Scalar(t, `SELECT count(*) FROM tide.maintenance_runs WHERE kind = 'forget'`); n != 1 {
		t.Errorf("forget runs: %d", n)
	}
	var summary string
	_ = l.DB.Store.Write.QueryRow(ctx, `SELECT summary::text FROM tide.maintenance_runs WHERE kind = 'forget'`).Scan(&summary)
	if strings.Contains(summary, testdb.IPA) {
		t.Error("the run's summary holds the address")
	}
	// Rebuilding after a deletion keeps it deleted.
	if _, err := Rebuild(ctx, l.DB.Store, l.Proc, true); err != nil {
		t.Fatal(err)
	}
	if derived(t, l) != after {
		t.Error("a rebuild after the deletion changed data")
	}

	// A restart (a new processor) then a full re-read from every source, as after a Blackbox
	// restore under a new epoch, with the address also written as IPv4-mapped IPv6.
	l.Proc = ingest.NewProcessor(l.Cfg, testdb.JourneyKey)
	var again []ingestObservation
	for _, page := range testdb.JourneyFeed() {
		for _, rec := range page {
			if o, v, _ := l.Norm.Blackbox(rec, "restored-epoch"); v == ingest.Accepted && o.IP == ip {
				o.ContentFP = "restored-" + o.ExternalKey
				again = append(again, o)
			}
		}
	}
	for _, e := range testdb.JourneyAccess() {
		if e.IPAddress == testdb.IPA {
			o, _, _ := l.Norm.Access(e)
			again = append(again, o)
			e.IPAddress, e.RayID = "::ffff:"+testdb.IPA, "0123456789abcdef"
			o, _, _ = l.Norm.Access(e)
			again = append(again, o)
		}
	}
	for _, e := range testdb.JourneySecurity() {
		if e.ClientIP == testdb.IPA {
			o, _, _ := l.Norm.Security("zone-test", e)
			again = append(again, o)
		}
	}
	if len(again) < 10 {
		t.Fatalf("only %d replayed observations carry the address", len(again))
	}
	if res := l.Apply(t, again); res.Accepted != 0 || res.Suppressed != len(again) {
		t.Errorf("replay after a restart: %+v, want all %d suppressed", res, len(again))
	}
	if derived(t, l) != after {
		t.Error("a replay after a restart brought deleted data back")
	}
}

type ingestObservation = domain.Observation

func TestWarningThrottleSurvivesRestarts(t *testing.T) {
	db := testdb.Open(t)
	ctx := context.Background()
	cfg := config.Default().Storage
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	t0 := time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)
	st := db.Store
	step := func(name string, gb float64, at time.Duration, want bool) {
		t.Helper()
		warned, err := WarnIfLarge(ctx, st, cfg, log, int64(gb*GB), t0.Add(at))
		if err != nil {
			t.Fatal(err)
		}
		if warned != want {
			t.Errorf("%s: warned %v, want %v", name, warned, want)
		}
	}
	step("below 4 GB", 3.9, 0, false)
	step("4 GB", 4.2, 0, true)
	step("an hour later", 4.3, time.Hour, false)
	// A restart: new pools, same database.
	st.Close()
	reopened, err := store.Open(ctx, db.AppURL, db.ReaderURL)
	if err != nil {
		t.Fatal(err)
	}
	st = reopened
	db.Store = reopened
	step("after a restart, same day", 4.4, 23*time.Hour, false)
	step("next day", 4.5, 24*time.Hour, true)
	step("5 GB warns at once", 5.1, 24*time.Hour+time.Minute, true)
	step("half an hour later", 5.2, 24*time.Hour+31*time.Minute, false)
	step("an hour later", 5.3, 25*time.Hour+time.Minute, true)
	lines := strings.Count(out.String(), `"msg":"database size above threshold"`)
	if lines != 4 || !strings.Contains(out.String(), `"level_name":"urgent"`) || !strings.Contains(out.String(), `"threshold_gb":5`) {
		t.Errorf("%d warnings:\n%s", lines, out.String())
	}
	if n := strings.Count(out.String(), `"level":"ERROR"`); n != 2 {
		t.Errorf("%d urgent warnings at ERROR, want 2:\n%s", n, out.String())
	}
}

func TestTakeSample(t *testing.T) {
	l := testjourney.Load(t)
	ctx := context.Background()
	now := testdb.JourneyNow
	s, err := TakeSample(ctx, l.DB.Store, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.DatabaseBytes < 1<<20 || s.Categories["events"] == 0 || s.Categories["observations"] == 0 || s.Categories["edge_traffic"] == 0 {
		t.Fatalf("sample %+v", s)
	}
	if _, err := TakeSample(ctx, l.DB.Store, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := l.Scalar(t, `SELECT count(*) FROM tide.storage_samples`); n != 1 {
		t.Errorf("samples in one hour: %d", n)
	}
	if _, err := TakeSample(ctx, l.DB.Store, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := l.Scalar(t, `SELECT count(*) FROM tide.storage_samples`); n != 2 {
		t.Errorf("samples: %d", n)
	}
}
