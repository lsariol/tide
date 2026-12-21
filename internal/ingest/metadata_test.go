package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/source/sonar"
	"github.com/lsariol/tide/internal/testdb"
)

func service(name, publicURL string, aliases []string, analytics string) sonar.Service {
	s := sonar.Service{Service: name, HostAliases: &aliases}
	if publicURL != "" {
		s.PublicURL = &publicURL
	}
	if analytics != "" {
		s.Analytics = &analytics
	}
	if s.HostAliases == nil || *s.HostAliases == nil {
		empty := []string{}
		s.HostAliases = &empty
	}
	return s
}

func project(name string, services ...sonar.Service) sonar.Project {
	return sonar.Project{Project: name, Services: services}
}

func answer(at time.Time, projects ...sonar.Project) sonar.Answer {
	return sonar.Answer{GeneratedAt: &at, Fresh: true, Projects: projects}
}

// sync applies one answer as the worker does: the hostnames, the edge rows, then the stored requests.
func (h *harness) sync(t *testing.T, a sonar.Answer) MetadataResult {
	t.Helper()
	ctx := context.Background()
	var res MetadataResult
	err := h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
		var err error
		if res, err = ApplyMetadata(ctx, tx, a); err != nil {
			return err
		}
		_, err = RefreshEdge(ctx, tx, h.runner.Proc.Rules, res.Changed)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.runner.reapply(ctx); err != nil {
		t.Fatal(err)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.host_reapply`); n != 0 {
		t.Fatalf("%d hostnames left to apply again", n)
	}
	return res
}

func (h *harness) owners(t *testing.T, host string) []domain.HostOwner {
	t.Helper()
	o, err := LoadHostOwners(context.Background(), h.db.Store.Write, []string{host})
	if err != nil {
		t.Fatal(err)
	}
	return o[host]
}

func hasWarning(res MetadataResult, part string) bool {
	return slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, part) })
}

// TestMetadataMapsHostnamesThroughAliases applies Sonar's labels to a database an earlier release's
// settings filled: compose names reach the projects they were aliases of, new hostnames and projects
// are added, an operational-only label takes the host's requests out of visitors, and labels Tide
// can't use are reported without touching what's known.
func TestMetadataMapsHostnamesThroughAliases(t *testing.T) {
	h := journey(t)
	pv := func() int64 {
		return scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE host = 'status.example.com' AND is_page_view AND visitor_id IS NOT NULL`)
	}
	before := pv()
	if before != 2 {
		t.Fatalf("visitor A's status page views: %d, want 2", before)
	}
	res := h.sync(t, answer(testdb.JourneyNow,
		project("personal-web", service("site", "https://personal.example.com", []string{"www.personal.example.com"}, "audience")),
		project("example-web", service("site", "https://www.example.com/", []string{"example.com"}, "audience")),
		project("status-web", service("site", "https://status.example.com", nil, "operational-only")),
		project("admin-web", service("panel", "https://admin.example.com/panel", nil, "audience")),
		project("legacy-web", service("site", "", nil, "audience")),
		project("cron", service("nightly", "", nil, "")),
		project("odd-web", service("site", "ftp://odd.example.com", []string{"not a host", "10.0.0.1"}, "audience")),
		project("typo-web", service("site", "https://typo.example.com", nil, "")),
		project("copy-web", service("site", "https://www.example.com", nil, "audience")),
	))
	wantChanged := []string{"admin.example.com", "example.com", "status.example.com", "typo.example.com", "www.personal.example.com"}
	if !slices.Equal(res.Changed, wantChanged) {
		t.Errorf("changed %v, want %v", res.Changed, wantChanged)
	}
	if res.Unlisted != 1 {
		t.Errorf("unlisted: %d, want 1 (legacy.example.com, which keeps its project)", res.Unlisted)
	}
	for _, w := range []string{
		`odd-web/site: its public URL "ftp://odd.example.com" has no usable hostname`,
		`odd-web/site: host alias "not a host" isn't a hostname`,
		`odd-web/site: host alias "10.0.0.1" isn't a hostname`,
		"typo-web/site: label com.mobasity.analytics is invalid",
		"hostname typo.example.com is new and its project's analytics label is invalid: it's operational-only",
		"hostname www.example.com is claimed by projects copy-web, example-site; it stays with example-site",
	} {
		if !hasWarning(res, w) {
			t.Errorf("no warning %q in %q", w, res.Warnings)
		}
	}
	if hasWarning(res, "cron/") {
		t.Errorf("a service with no hostname was reported: %q", res.Warnings)
	}
	for host, want := range map[string]string{
		"personal.example.com": "personal-site/audience", "www.personal.example.com": "personal-site/audience",
		"example.com": "example-site/audience", "www.example.com": "example-site/audience",
		"status.example.com": "status-site/operational-only", "admin.example.com": "admin-web/audience",
		"typo.example.com": "typo-web/operational-only", "legacy.example.com": "legacy-site/audience",
	} {
		o := h.owners(t, host)
		if len(o) != 1 || o[0].Since != nil || o[0].Project+"/"+o[0].Analytics != want {
			t.Errorf("%s: %+v, want one owner from the start, %s", host, o, want)
		}
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.projects p JOIN tide.project_aliases a ON a.project_id = p.id
		WHERE p.origin = 'sonar' AND a.alias = p.id AND p.id IN ('admin-web', 'typo-web')`); n != 2 {
		t.Errorf("new projects from Sonar: %d, want 2", n)
	}
	// Access sign-ins name only their host: they now have its project.
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE kind = 'auth' AND project_id = 'admin-web'`); n != 2 {
		t.Errorf("sign-ins under admin-web: %d, want 2", n)
	}
	// The status page is operational only: kept and counted, out of visitors.
	if n := pv(); n != 0 {
		t.Errorf("status page views with a visitor: %d, want 0", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE host = 'status.example.com' AND excluded = 'host'`); n != 2 {
		t.Errorf("status requests excluded by host: %d, want 2", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.events WHERE host = 'status.example.com'`); n != 3 {
		t.Errorf("status requests stored: %d, want 3", n)
	}
	if n := scalar[int64](t, h, `SELECT count(*) FROM tide.sessions WHERE 'status-site' = ANY(projects)`); n != 0 {
		t.Errorf("sessions on the status page: %d", n)
	}
	// A rebuild derives the same.
	want := snapshot(t, h)
	h.rederive(t)
	if got := snapshot(t, h); got != want {
		t.Errorf("a rebuild changed what the synchronization derived")
	}

	// The same answer again changes nothing.
	if res := h.sync(t, answer(testdb.JourneyNow.Add(5*time.Minute),
		project("status-web", service("site", "https://status.example.com", nil, "operational-only")))); len(res.Changed) != 0 {
		t.Errorf("a repeated answer changed %v", res.Changed)
	}
	// An invalid label keeps the last known policy; a valid one counts the visits again.
	if res := h.sync(t, answer(testdb.JourneyNow.Add(10*time.Minute),
		project("status-web", service("site", "https://status.example.com", nil, "")))); len(res.Changed) != 0 || pv() != 0 {
		t.Errorf("an invalid label changed %v; %d page views", res.Changed, pv())
	}
	if res := h.sync(t, answer(testdb.JourneyNow.Add(15*time.Minute),
		project("status-web", service("site", "https://status.example.com", nil, "Audience")))); !slices.Equal(res.Changed, []string{"status.example.com"}) || pv() != before {
		t.Errorf("relabelled audience: changed %v; %d page views, want %d", res.Changed, pv(), before)
	}
	if got := snapshot(t, h); got == want {
		t.Error("relabelling changed nothing")
	}
}

// TestHostnameKeepsItsHistory moves a hostname between projects: requests and edge hours before the
// move stay with the old project, later ones go to the new one, and a hostname Sonar stops listing
// keeps its last project.
func TestHostnameKeepsItsHistory(t *testing.T) {
	h := journey(t)
	h.sync(t, answer(testdb.JourneyDay.Add(12*time.Hour), project("admin-web", service("panel", "https://admin.example.com", nil, "audience"))))
	moved := testdb.JourneyDay.Add(12*time.Hour + 30*time.Minute)
	res := h.sync(t, answer(moved, project("admin-web", service("panel", "", nil, "audience")),
		project("panel-web", service("site", "https://admin.example.com", nil, "operational-only"))))
	if !slices.Equal(res.Changed, []string{"admin.example.com"}) {
		t.Fatalf("changed %v", res.Changed)
	}
	o := h.owners(t, "admin.example.com")
	if len(o) != 2 || o[0].Since != nil || o[0].Project != "admin-web" || o[1].Since == nil || !o[1].Since.Equal(moved) ||
		o[1].Project != "panel-web" || !o[1].Operational() {
		t.Fatalf("owners: %+v", o)
	}
	rows, err := h.db.Store.Write.Query(context.Background(), `SELECT to_char(occurred_at, 'HH24:MI') || ' ' || project_id || ' ' || COALESCE(excluded, '-')
		FROM tide.events WHERE kind = 'auth' ORDER BY occurred_at`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"12:11 admin-web -", "12:40 panel-web host"}; !slices.Equal(got, want) {
		t.Errorf("sign-ins: %v, want %v", got, want)
	}

	// Edge hours on either side of the move.
	ctx := context.Background()
	hour := testdb.JourneyDay.Add(12 * time.Hour)
	groups := []cloudflare.EdgeGroup{
		{Hour: hour, Host: "admin.example.com", UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", Path: "/", Status: 200, CacheStatus: "miss", Count: 4, SampleInterval: 1},
		{Hour: hour.Add(time.Hour), Host: "admin.example.com", UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", Path: "/", Status: 200, CacheStatus: "miss", Count: 6, SampleInterval: 1},
	}
	edge := func() []string {
		rows, err := h.db.Store.Write.Query(ctx, `SELECT to_char(hour, 'HH24') || ' ' || project_id || ' ' || COALESCE(exclusion, '-') FROM tide.edge_traffic
			WHERE host = 'admin.example.com' ORDER BY hour`)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	err = h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
		_, err := StoreEdge(ctx, tx, h.runner.Proc.Rules, "zone-admin", hour, hour.Add(2*time.Hour), groups)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"12 admin-web -", "13 panel-web host"}
	if got := edge(); !slices.Equal(got, want) {
		t.Errorf("edge hours: %v, want %v", got, want)
	}
	err = h.db.Store.InBatch(ctx, h.runner.Generation, func(tx pgx.Tx) error {
		_, err := RefreshEdge(ctx, tx, h.runner.Proc.Rules, nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := edge(); !slices.Equal(got, want) {
		t.Errorf("edge hours after a refresh: %v, want %v", got, want)
	}

	// Removed from Sonar's answer: kept as it was.
	res = h.sync(t, answer(moved.Add(time.Hour), project("panel-web", service("site", "", nil, "operational-only"))))
	if len(res.Changed) != 0 || res.Unlisted < 1 || len(h.owners(t, "admin.example.com")) != 2 {
		t.Errorf("after removal: %+v, owners %+v", res, h.owners(t, "admin.example.com"))
	}
	// Two projects claiming a hostname nobody owns yet: it stays without a project.
	res = h.sync(t, answer(moved.Add(2*time.Hour), project("one-web", service("site", "https://shared.example.com", nil, "audience")),
		project("two-web", service("site", "https://shared.example.com", nil, "audience"))))
	if len(res.Changed) != 0 || len(h.owners(t, "shared.example.com")) != 0 ||
		!hasWarning(res, "hostname shared.example.com is claimed by projects one-web, two-web; it's left without a project") {
		t.Errorf("a contested new hostname: %+v", res)
	}
}

// sonarServer answers /v1/monitor/projects from a queue of replies, repeating the last.
type sonarServer struct {
	*httptest.Server
	mu      sync.Mutex
	replies []func(w http.ResponseWriter)
	calls   int
}

func newSonarServer(t *testing.T) *sonarServer {
	s := &sonarServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/monitor/projects" || r.Header.Get("Authorization") != "Bearer sonar-tide-token-0123456789-0123456789" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		reply := s.replies[min(s.calls, len(s.replies)-1)]
		s.calls++
		s.mu.Unlock()
		reply(w)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *sonarServer) queue(replies ...func(w http.ResponseWriter)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies, s.calls = replies, 0
}

func reply(a sonar.Answer) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(a) }
}

func status(code int) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(code) }
}

// TestMetadataWorkerKeepsTheLastGoodAnswer runs the worker against a Sonar that answers, then fails,
// then serves a stale snapshot: the hostnames stay as last read and the source says why, until a
// good answer clears the error.
func TestMetadataWorkerKeepsTheLastGoodAnswer(t *testing.T) {
	h := newHarness(t, testdb.JourneySettings)
	h.cfg.Sonar.PollInterval = 20 * time.Millisecond
	s := newSonarServer(t)
	good := answer(testdb.JourneyNow, project("status-web", service("site", "https://status.example.com", nil, "operational-only")))
	stale := good
	stale.Fresh = false
	s.queue(reply(good), status(http.StatusServiceUnavailable), reply(stale))
	src := Sources{Sonar: sonar.New(s.URL, "sonar-tide-token-0123456789-0123456789")}
	h.runUntil(t, src, func() bool {
		st := h.state(t, SourceSonar, MetadataPartition)
		return st.Failures >= 3 && strings.Contains(st.LastError, "stale")
	})
	if o := h.owners(t, "status.example.com"); len(o) != 1 || !o[0].Operational() {
		t.Errorf("after the failures: %+v", o)
	}
	var lastErrorAt *time.Time
	if err := h.db.Store.Write.QueryRow(context.Background(), `SELECT last_error_at FROM tide.source_state WHERE source = 'sonar'`).Scan(&lastErrorAt); err != nil || lastErrorAt == nil {
		t.Fatalf("last_error_at: %v %v", lastErrorAt, err)
	}
	rt := runtimeOf(h, MetadataWorker)
	if !strings.Contains(rt.LastError, "fresh: false") {
		t.Errorf("runtime while failing: %+v", rt)
	}

	relabelled := answer(testdb.JourneyNow.Add(time.Minute), project("status-web", service("site", "https://status.example.com", nil, "audience")),
		project("typo-web", service("site", "https://typo.example.com", nil, "")))
	s.queue(reply(relabelled))
	h.runUntil(t, src, func() bool {
		return h.state(t, SourceSonar, MetadataPartition).Failures == 0 && len(runtimeOf(h, MetadataWorker).Warnings) > 0
	})
	st := h.state(t, SourceSonar, MetadataPartition)
	if st.LastError != "" {
		t.Errorf("last_error after recovering: %q", st.LastError)
	}
	if o := h.owners(t, "status.example.com"); len(o) != 1 || o[0].Operational() {
		t.Errorf("after recovering: %+v", o)
	}
	rt = runtimeOf(h, MetadataWorker)
	if rt.LastError != "" || !slices.ContainsFunc(rt.Warnings, func(w string) bool { return strings.Contains(w, "typo-web/site") }) {
		t.Errorf("runtime after recovering: %+v", rt)
	}

	// A Sonar from before v0.4.0 answers without labels: nothing is changed.
	old := `{"generated_at":"2026-03-02T15:00:00Z","fresh":true,"projects":[{"project":"status-web","services":[{"service":"site","public_url":"https://elsewhere.example.com"}]}]}`
	s.queue(func(w http.ResponseWriter) { _, _ = w.Write([]byte(old)) })
	h.runUntil(t, src, func() bool { return h.state(t, SourceSonar, MetadataPartition).Failures > 0 })
	if st := h.state(t, SourceSonar, MetadataPartition); !strings.Contains(st.LastError, "v0.4.0") || len(h.owners(t, "elsewhere.example.com")) != 0 {
		t.Errorf("an old Sonar: %q", st.LastError)
	}
}

func runtimeOf(h *harness, name string) (s struct {
	State, LastError string
	Warnings         []string
}) {
	for _, r := range h.runner.Health.Sources() {
		if r.Name == name {
			s.State, s.LastError, s.Warnings = r.State, r.LastError, r.Warnings
		}
	}
	return s
}
