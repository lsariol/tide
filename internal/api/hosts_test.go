package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/maintenance"
	"github.com/lsariol/tide/internal/testdb"
)

type hostsAnswer struct {
	Data     analytics.Hosts    `json:"data"`
	Coverage analytics.Coverage `json:"coverage"`
}

func (j *journeyAPI) hosts(t *testing.T, query string) (hostsAnswer, []byte) {
	t.Helper()
	code, _, body := j.get(t, "/v1/hosts?"+query, vistaToken)
	if code != 200 {
		t.Fatalf("/v1/hosts?%s: %d %s", query, code, body)
	}
	var a hostsAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		t.Fatal(err)
	}
	return a, body
}

// sonarRow is a row of Sonar's traffic_hours, as its export writes it.
type sonarRow struct {
	host                    string
	hour                    time.Time
	requests, errors, bytes int64
}

// importSonar runs the one-time import script as tide_app, the way the procedure does.
func importSonar(t *testing.T, url string, rows []sonarRow) {
	t.Helper()
	ctx := context.Background()
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "db", "import-sonar-traffic.sql"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE sonar_traffic (host text, hour timestamptz, requests bigint, errors_5xx bigint, bytes bigint)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CopyFrom(ctx, pgx.Identifier{"sonar_traffic"}, []string{"host", "hour", "requests", "errors_5xx", "bytes"},
		pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
			r := rows[i]
			return []any{r.host, r.hour, r.requests, r.errors, r.bytes}, nil
		})); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(script)); err != nil {
		t.Fatalf("import script: %v", err)
	}
}

// historySums is what tide.edge_history holds, to compare before and after an operation.
func historySums(t *testing.T, j *journeyAPI) [5]int64 {
	t.Helper()
	var s [5]int64
	err := j.l.DB.Store.Write.QueryRow(context.Background(), `SELECT count(*), COALESCE(sum(requests), 0), COALESCE(sum(errors_5xx), 0),
		COALESCE(sum(bytes), 0), COALESCE(sum(extract(epoch FROM imported_at))::bigint, 0) FROM tide.edge_history`).Scan(&s[0], &s[1], &s[2], &s[3], &s[4])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hostByName(a hostsAnswer, name string) *analytics.HostTraffic {
	for i := range a.Data.Hosts {
		if a.Data.Hosts[i].Host == name {
			return &a.Data.Hosts[i]
		}
	}
	return nil
}

func sumStatuses(s analytics.StatusClasses) int64 {
	return s.S1xx + s.S2xx + s.S3xx + s.S4xx + s.S5xx + s.Unknown
}

func sumNamed(l []analytics.NamedCount) int64 {
	var n int64
	for _, x := range l {
		n += x.Count
	}
	return n
}

// reconcile checks every way the answer adds up: hosts to totals, projects and unattributed hosts
// to totals, trends to totals, statuses and exclusions to their requests.
func reconcile(t *testing.T, name string, a hostsAnswer) {
	t.Helper()
	d := a.Data
	var edge analytics.HostEdge
	var origin analytics.HostOrigin
	var edgeTrend, originTrend int64
	for _, h := range d.Hosts {
		if h.Edge != nil {
			x := h.Edge
			edge.Requests += x.Requests
			edge.Included += x.Included
			edge.Excluded += x.Excluded
			edge.Historical += x.Historical
			edge.Bytes += x.Bytes
			if x.Requests != x.Included+x.Excluded+x.Historical || sumStatuses(x.Statuses) != x.Requests || sumNamed(x.Exclusions) != x.Excluded {
				t.Errorf("%s: %s's edge doesn't add up: %+v", name, h.Host, x)
			}
		}
		if h.Origin != nil {
			x := h.Origin
			origin.Requests += x.Requests
			origin.Included += x.Included
			origin.Excluded += x.Excluded
			if x.Requests != x.Included+x.Excluded || sumStatuses(x.Statuses) != x.Requests || sumNamed(x.Exclusions) != x.Excluded {
				t.Errorf("%s: %s's origin doesn't add up: %+v", name, h.Host, x)
			}
		}
		var er, or int64
		for _, p := range h.Trend {
			if p.EdgeRequests != nil {
				er += *p.EdgeRequests
			}
			if p.OriginRequests != nil {
				or += *p.OriginRequests
			}
		}
		if h.Edge != nil && er != h.Edge.Requests || h.Origin != nil && or != h.Origin.Requests {
			t.Errorf("%s: %s's trend adds up to %d at the edge and %d at the origin: %+v %+v", name, h.Host, er, or, h.Edge, h.Origin)
		}
	}
	for _, p := range d.Totals.Trend {
		if p.EdgeRequests != nil {
			edgeTrend += *p.EdgeRequests
		}
		if p.OriginRequests != nil {
			originTrend += *p.OriginRequests
		}
	}
	if te := d.Totals.Edge; te != nil && (te.Requests != edge.Requests || te.Included != edge.Included || te.Excluded != edge.Excluded ||
		te.Historical != edge.Historical || te.Bytes != edge.Bytes || edgeTrend != te.Requests || sumNamed(te.Exclusions) != te.Excluded) {
		t.Errorf("%s: edge totals %+v, hosts add up to %+v, trend %d", name, te, edge, edgeTrend)
	}
	if to := d.Totals.Origin; to != nil && (to.Requests != origin.Requests || to.Included != origin.Included || to.Excluded != origin.Excluded ||
		originTrend != to.Requests) {
		t.Errorf("%s: origin totals %+v, hosts add up to %+v, trend %d", name, to, origin, originTrend)
	}
	var projEdge, projOrigin int64
	for _, p := range d.Projects {
		if p.Edge != nil {
			projEdge += p.Edge.Requests
		}
		if p.Origin != nil {
			projOrigin += p.Origin.Requests
		}
	}
	for _, h := range d.Hosts {
		if h.Project == nil {
			if h.Edge != nil {
				projEdge += h.Edge.Requests
			}
			if h.Origin != nil {
				projOrigin += h.Origin.Requests
			}
		}
	}
	if d.Totals.Edge != nil && projEdge != d.Totals.Edge.Requests || d.Totals.Origin != nil && projOrigin != d.Totals.Origin.Requests {
		t.Errorf("%s: projects and unattributed hosts add up to %d and %d", name, projEdge, projOrigin)
	}
}

// TestOperationalHosts checks /v1/hosts against the stored data and the audience endpoints, then
// imports Sonar's history and checks it survives collection, rebuild, a retry and a host exclusion.
func TestOperationalHosts(t *testing.T) {
	j := newJourneyAPI(t)
	ctx := context.Background()
	q := day + "&bucket=hour"

	before, _ := j.hosts(t, q)
	reconcile(t, "before", before)
	te, to := before.Data.Totals.Edge, before.Data.Totals.Origin
	// Every row the edge stored, excluded or not, and every request line, excluded or not.
	raw := j.l.Scalar(t, `SELECT sum(requests) FROM tide.edge_traffic`)
	lines := j.l.Scalar(t, `SELECT count(*) FROM tide.events WHERE kind = 'http'`)
	if te.Requests != raw || te.Historical != 0 || to.Requests != lines {
		t.Errorf("operational totals: edge %d of %d stored, origin %d of %d lines", te.Requests, raw, to.Requests, lines)
	}
	// The audience is the included part, exactly what /v1/traffic and /v1/overview count.
	_, tr, _ := j.get(t, "/v1/traffic?"+day, vistaToken)
	_, ov, _ := j.get(t, "/v1/overview?"+day, vistaToken)
	if float64(te.Included) != num(tr, "data", "edge", "estimated_requests") || float64(te.Excluded) != num(tr, "data", "edge", "excluded_requests") ||
		float64(to.Included) != num(ov, "data", "requests", "current") || float64(to.Excluded) != num(ov, "data", "requests_excluded") {
		t.Errorf("audience versus operational: edge %+v, origin %+v; traffic edge %v, overview %v excluded %v", te, to,
			dig(tr, "data", "edge", "estimated_requests"), dig(ov, "data", "requests", "current"), dig(ov, "data", "requests_excluded"))
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM (SELECT host FROM tide.edge_traffic UNION SELECT host FROM tide.events WHERE kind = 'http' AND host IS NOT NULL) h`); int64(len(before.Data.Hosts)) != n {
		t.Errorf("every host, not the top few: %d of %d", len(before.Data.Hosts), n)
	}
	// Sonar's own checks are excluded from the audience, never from the operational view.
	if st := hostByName(before, "status.example.com"); st == nil || st.Edge.Requests != 30 || st.Edge.Included != 0 ||
		len(st.Edge.Exclusions) != 1 || st.Edge.Exclusions[0].Name != "user_agent" {
		t.Errorf("monitoring requests: %+v", st)
	}
	// A host Tide never read a request line for has unknown origin traffic, not zero.
	if u := hostByName(before, "unknown.example.org"); u == nil || u.Origin != nil || u.Project != nil || u.Edge.Statuses.S4xx != 2 {
		t.Errorf("an unattributed edge-only host: %+v", u)
	}
	if w := hostByName(before, "www.example.com"); w == nil || w.Origin == nil || w.Project == nil || *w.Project != "example-site" {
		t.Errorf("www.example.com: %+v", w)
	}

	// Several hosts in one request, normalized like stored hosts; one never seen answers with zeros.
	sel, _ := j.hosts(t, day+"&host=www.example.com,STATUS.example.com.,nosuch.example.com")
	if len(sel.Data.Hosts) != 3 || hostByName(sel, "status.example.com") == nil {
		t.Fatalf("selected hosts: %+v", sel.Data.Hosts)
	}
	if n := hostByName(sel, "nosuch.example.com"); n == nil || n.Edge == nil || n.Edge.Requests != 0 || n.Origin != nil || len(n.Trend) != 0 {
		t.Errorf("a host without traffic: %+v", n)
	}
	reconcile(t, "selected", sel)
	if code, m, _ := j.get(t, "/v1/traffic?"+day+"&host=a.example.com,b.example.com", vistaToken); code != 400 || dig(m, "error", "code") != "invalid_parameter" {
		t.Errorf("a host list elsewhere: %d %v", code, m)
	}

	// Sonar's history: the journey's edge estimates start at 11:00 and reach 15:00.
	h := func(d, hh int) time.Time { return time.Date(2026, 3, d, hh, 0, 0, 0, time.UTC) }
	rows := []sonarRow{
		{"WWW.Example.com.", h(2, 8), 100, 2, 1000},
		{"www.example.com:443", h(2, 8), 5, 0, 50},
		{"www.example.com", h(2, 9), 50, 0, 500},
		{"status.example.com", h(2, 9), 120, 0, 12000},
		{"old.example.net", h(2, 10), 7, 9, 70},     // an estimate of 5xx answers above its requests
		{"www.example.com", h(2, 11), 999, 9, 9999}, // Tide's own estimates cover these two hours
		{"www.example.com", h(2, 12), 999, 9, 9999},
		{"personal.example.com", h(1, 23), 3, 0, 30},
	}
	importSonar(t, j.l.DB.AppURL, rows)
	first := historySums(t, j)
	if first[0] != 5 || first[1] != 105+50+120+7+3 || first[2] != 2+9 || first[3] != 1050+500+12000+70+30 {
		t.Fatalf("imported: %v", first)
	}
	importSonar(t, j.l.DB.AppURL, rows)
	if again := historySums(t, j); again != first {
		t.Errorf("a second run changed the import: %v, then %v", first, again)
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM tide.edge_history WHERE host = 'personal.example.com' AND project_id = 'personal-site'`); n != 1 {
		t.Errorf("imported hosts keep their project")
	}

	after, body := j.hosts(t, q)
	reconcile(t, "after", after)
	golden(t, "hosts", 200, body)
	noAddresses(t, "hosts", body)
	ta := after.Data.Totals.Edge
	if ta.Requests != te.Requests+282 || ta.Historical != 282 || ta.Included != te.Included || ta.Excluded != te.Excluded {
		t.Errorf("with the import: %+v, before %+v", ta, te)
	}
	c := after.Data.EdgeCoverage
	if !c.DetailedFrom.Equal(h(2, 11)) || !c.DetailedTo.Equal(h(2, 15)) || !c.HistoricalFrom.Equal(h(1, 23)) || !c.HistoricalTo.Equal(h(2, 11)) ||
		!reflect.DeepEqual(c.HistoricalSources, []string{"sonar"}) {
		t.Errorf("edge coverage: %+v", c)
	}
	for _, b := range after.Data.Buckets {
		hr := b.Start.Hour()
		want := [2]int{0, 0}
		switch {
		case hr >= 8 && hr <= 10:
			want = [2]int{1, 1}
		case hr >= 11 && hr <= 14:
			want = [2]int{1, 0}
		}
		if b.Hours != 1 || [2]int{b.EdgeHours, b.HistoricalHours} != want || b.OriginObserved != (hr >= 12) {
			t.Errorf("bucket %s: %+v", b.Start.Format("15:04"), b)
		}
	}
	old := hostByName(after, "old.example.net")
	if old == nil || old.Edge.Statuses.S5xx != 7 || old.Edge.Statuses.Unknown != 0 || old.Edge.Historical != 7 || old.Origin != nil || old.Project != nil {
		t.Errorf("a host only in the history: %+v", old)
	}
	www := hostByName(after, "www.example.com")
	if www.Edge.Historical != 155 || www.Edge.Requests != hostByName(before, "www.example.com").Edge.Requests+155 || www.Edge.Statuses.S5xx != 2 {
		t.Errorf("www.example.com with its history, the overlapping hours left out: %+v", www.Edge)
	}
	if p := www.Trend[0]; !p.Start.Equal(h(2, 8)) || *p.EdgeRequests != 105 || p.EdgeIncluded != nil || p.OriginRequests != nil {
		t.Errorf("an imported hour: included and origin are unknown, not zero: %+v", p)
	}
	if www.Edge.SampleInterval == nil || *www.Edge.SampleInterval != 1 {
		t.Errorf("the sample interval is Tide's own estimates', not the imported hours': %v", www.Edge.SampleInterval)
	}
	// The audience doesn't take imported hours: they carry no class, path or exclusion.
	if _, tr2, _ := j.get(t, "/v1/traffic?"+day, vistaToken); num(tr2, "data", "edge", "estimated_requests") != float64(te.Included) {
		t.Errorf("imported history reached the audience: %v", dig(tr2, "data", "edge"))
	}
	if cov := after.Coverage; len(cov.Sources) != 2 {
		t.Errorf("coverage is the feed's and the edge's: %+v", cov.Sources)
	}

	// An imported hour Tide's own estimates cover, written by hand, never counts twice.
	if _, err := j.l.DB.Store.Write.Exec(ctx, `INSERT INTO tide.edge_history (host, hour, requests, errors_5xx, bytes, source) VALUES ('www.example.com', $1, 500, 0, 0, 'test')`, h(2, 13)); err != nil {
		t.Fatal(err)
	}
	if x, _ := j.hosts(t, q); x.Data.Totals.Edge.Requests != ta.Requests {
		t.Errorf("an overlapping imported hour was counted: %d, want %d", x.Data.Totals.Edge.Requests, ta.Requests)
	}
	if _, err := j.l.DB.Store.Write.Exec(ctx, `DELETE FROM tide.edge_history WHERE source = 'test'`); err != nil {
		t.Fatal(err)
	}

	// Collection replaces its own hours, including a window reaching into the imported ones.
	err := j.l.DB.Store.InBatch(ctx, j.l.Lease.Generation, func(tx pgx.Tx) error {
		_, err := ingest.StoreEdge(ctx, tx, j.l.Cfg, j.l.Proc.Rules, "zone-test", h(2, 6), h(2, 15), testdb.JourneyEdge())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := historySums(t, j); s != first {
		t.Errorf("collection changed the imported history: %v, was %v", s, first)
	}
	// A rebuild keeps it, and gives its hosts their projects again.
	if _, err := j.l.DB.Store.Write.Exec(ctx, `UPDATE tide.edge_history SET project_id = NULL`); err != nil {
		t.Fatal(err)
	}
	r, err := maintenance.Rebuild(ctx, j.l.DB.Store, j.l.Proc, true)
	if err != nil {
		t.Fatal(err)
	}
	if s := historySums(t, j); s != first || r.EdgeRowsChanged < 3 {
		t.Errorf("rebuild: history %v, was %v; %d edge rows changed", s, first, r.EdgeRowsChanged)
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM tide.edge_history WHERE project_id IS NOT NULL`); n != 4 {
		t.Errorf("rebuild gave %d imported rows a project, want 4", n)
	}
	if again, _ := j.hosts(t, q); !reflect.DeepEqual(again.Data, after.Data) {
		t.Errorf("collection and rebuild changed the answer")
	}

	// A new exclusion moves requests from included to excluded; the operational total stays.
	rules := j.l.Proc.Rules
	rules.ExcludedHosts = []string{"personal.example.com"}
	err = j.l.DB.Store.InBatch(ctx, j.l.Lease.Generation, func(tx pgx.Tx) error {
		_, err := ingest.RefreshEdge(ctx, tx, j.l.Cfg, rules)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ex, _ := j.hosts(t, q)
	reconcile(t, "excluded host", ex)
	if e := ex.Data.Totals.Edge; e.Requests != ta.Requests || e.Included != ta.Included-10 || e.Excluded != ta.Excluded+10 {
		t.Errorf("after excluding a host: %+v, before %+v", e, ta)
	}

	// Rolling the import back leaves what was there before it.
	if _, err := j.l.DB.Store.Write.Exec(ctx, `DELETE FROM tide.edge_history WHERE source = 'sonar'`); err != nil {
		t.Fatal(err)
	}
	if n := j.l.Scalar(t, `SELECT count(*) FROM tide.edge_history`); n != 0 {
		t.Errorf("rollback left %d rows", n)
	}
}

// TestHostsWithoutEdge: with the edge off and nothing stored, edge figures are unknown, not zero.
func TestHostsWithoutEdge(t *testing.T) {
	j := newJourneyAPI(t)
	for _, q := range []string{`DELETE FROM tide.edge_traffic`, `DELETE FROM tide.source_state WHERE source = '` + domain.SourceEdge + `'`} {
		if _, err := j.l.DB.Store.Write.Exec(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := j.hosts(t, day)
	if a.Data.Totals.Edge != nil || a.Data.EdgeCoverage.DetailedFrom != nil || len(a.Data.Hosts) == 0 {
		t.Fatalf("without the edge: %+v", a.Data.Totals)
	}
	for _, h := range a.Data.Hosts {
		if h.Edge != nil {
			t.Errorf("%s has edge figures", h.Host)
		}
		for _, p := range h.Trend {
			if p.EdgeRequests != nil {
				t.Errorf("%s has an edge point", h.Host)
			}
		}
	}
	reconcile(t, "without edge", a)
	// The import refuses to run before Tide has its own estimates to stop at.
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, j.l.DB.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	script, _ := os.ReadFile(filepath.Join("..", "..", "scripts", "db", "import-sonar-traffic.sql"))
	_, _ = conn.Exec(ctx, `CREATE TEMP TABLE sonar_traffic (host text, hour timestamptz, requests bigint, errors_5xx bigint, bytes bigint)`)
	if _, err := conn.Exec(ctx, string(script)); err == nil || !strings.Contains(err.Error(), "Tide has no edge estimates yet") {
		t.Errorf("the import without a cutoff: %v", err)
	}
}
