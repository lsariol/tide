package analytics

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
)

// Hosts is the operational view: every hostname's traffic as Tide collected it, excluded requests
// included and itemized, so the audience figures elsewhere can be reconciled with it.
type Hosts struct {
	EdgeCoverage EdgeCoverage  `json:"edge_coverage"`
	Totals       HostTotals    `json:"totals"`
	Hosts        []HostTraffic `json:"hosts"`
	Projects     []HostProject `json:"projects"`
	Buckets      []HostBucket  `json:"buckets"`
}

// EdgeCoverage is where the edge figures come from over time, whatever the range.
type EdgeCoverage struct {
	DetailedFrom      *time.Time `json:"detailed_from"`      // the edge source's first read: Tide's own estimates start here
	DetailedTo        *time.Time `json:"detailed_to"`        // how far every zone has read
	HistoricalFrom    *time.Time `json:"historical_from"`    // the first imported hour
	HistoricalTo      *time.Time `json:"historical_to"`      // the end of the last imported hour
	HistoricalSources []string   `json:"historical_sources"` // the collectors imported hours came from
}

// HostTotals adds up every host in the answer.
type HostTotals struct {
	Hosts  int         `json:"hosts"`
	Edge   *HostEdge   `json:"edge"`
	Origin *HostOrigin `json:"origin"`
	Trend  []HostPoint `json:"trend"`
}

// HostTraffic is one hostname's traffic. Edge is null when no edge figures cover the range; origin
// is null when Tide has never read a request line for the host, so its origin traffic is unknown.
type HostTraffic struct {
	Host string `json:"host"`
	// Project is the project that held the host last in the range: its hostname owners say which, over time.
	Project *string `json:"project"`
	// Analytics is the policy its owner's labels give it now: operational-only traffic is left out of
	// audience figures (excluded by reason host). Null for a host no project owns.
	Analytics *string     `json:"analytics" enum:"audience|operational-only"`
	Edge      *HostEdge   `json:"edge"`
	Origin    *HostOrigin `json:"origin"`
	Trend     []HostPoint `json:"trend"`
}

// HostProject is a project's hosts added up.
type HostProject struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Aliases []string    `json:"aliases"`
	Hosts   []string    `json:"hosts"`
	Edge    *HostEdge   `json:"edge"`
	Origin  *HostOrigin `json:"origin"`
	Trend   []HostPoint `json:"trend"`
}

// HostEdge is Cloudflare's estimate of every request a host's visitors made, cached, excluded and
// imported ones included: requests = included + excluded + historical.
type HostEdge struct {
	Requests        int64         `json:"requests"`
	Included        int64         `json:"included_requests"`
	Excluded        int64         `json:"excluded_requests"`
	Exclusions      []NamedCount  `json:"exclusions"`
	Historical      int64         `json:"historical_requests"`
	Statuses        StatusClasses `json:"status_classes"`
	Bytes           int64         `json:"bytes"`
	ServedFromCache int64         `json:"served_from_cache"`
	SampleInterval  *float64      `json:"mean_sample_interval"`
	weightedSample  float64
}

// HostOrigin is every request line Tide read for a host: requests = included + excluded.
type HostOrigin struct {
	Requests      int64         `json:"requests"`
	Included      int64         `json:"included_requests"`
	Excluded      int64         `json:"excluded_requests"`
	Exclusions    []NamedCount  `json:"exclusions"`
	Statuses      StatusClasses `json:"status_classes"`
	BytesObserved *int64        `json:"bytes_observed"`
	BytesSamples  int64         `json:"bytes_samples"`
}

// StatusClasses counts requests by status class; unknown is no status, or one the edge didn't have
// (an imported hour keeps only its 5xx answers).
type StatusClasses struct {
	S1xx    int64 `json:"1xx"`
	S2xx    int64 `json:"2xx"`
	S3xx    int64 `json:"3xx"`
	S4xx    int64 `json:"4xx"`
	S5xx    int64 `json:"5xx"`
	Unknown int64 `json:"unknown"`
}

// HostBucket says what covers one bucket: a trend point missing from a covered bucket is zero, and
// from an uncovered one unknown.
type HostBucket struct {
	Start           time.Time `json:"start"`
	Hours           int       `json:"hours"`
	EdgeHours       int       `json:"edge_hours"`       // hours with edge figures, Tide's own or imported
	HistoricalHours int       `json:"historical_hours"` // of those, imported
	OriginObserved  bool      `json:"origin_observed"`  // the bucket ends after Tide's first observation
}

// HostPoint is one bucket with traffic. A field is null where its source doesn't cover the bucket;
// edge_included_requests also where only imported hours do.
type HostPoint struct {
	Start          time.Time `json:"start"`
	EdgeRequests   *int64    `json:"edge_requests"`
	EdgeIncluded   *int64    `json:"edge_included_requests"`
	Edge5xx        *int64    `json:"edge_responses_5xx"`
	EdgeBytes      *int64    `json:"edge_bytes"`
	OriginRequests *int64    `json:"origin_requests"`
	Origin5xx      *int64    `json:"origin_responses_5xx"`
}

// statusSQL counts a status column's classes; anything outside 100–599 is unknown.
func statusSQL(agg, col string) string {
	s := ""
	for c := 1; c <= 5; c++ {
		s += fmt.Sprintf("COALESCE(%s FILTER (WHERE %s BETWEEN %d AND %d), 0)::bigint, ", agg, col, c*100, c*100+99)
	}
	return s + fmt.Sprintf("COALESCE(%s FILTER (WHERE %s IS NULL OR %s NOT BETWEEN 100 AND 599), 0)::bigint", agg, col, col)
}

func (s *StatusClasses) dest() []any {
	return []any{&s.S1xx, &s.S2xx, &s.S3xx, &s.S4xx, &s.S5xx, &s.Unknown}
}

func (s *StatusClasses) add(o StatusClasses) {
	s.S1xx += o.S1xx
	s.S2xx += o.S2xx
	s.S3xx += o.S3xx
	s.S4xx += o.S4xx
	s.S5xx += o.S5xx
	s.Unknown += o.Unknown
}

func (x *HostEdge) add(o *HostEdge) {
	x.Requests += o.Requests
	x.Included += o.Included
	x.Excluded += o.Excluded
	x.Historical += o.Historical
	x.Statuses.add(o.Statuses)
	x.Bytes += o.Bytes
	x.ServedFromCache += o.ServedFromCache
	x.weightedSample += o.weightedSample
	x.Exclusions = addNamed(x.Exclusions, o.Exclusions)
}

func (x *HostOrigin) add(o *HostOrigin) {
	x.Requests += o.Requests
	x.Included += o.Included
	x.Excluded += o.Excluded
	x.Statuses.add(o.Statuses)
	x.BytesSamples += o.BytesSamples
	if o.BytesObserved != nil {
		v := *o.BytesObserved
		if x.BytesObserved != nil {
			v += *x.BytesObserved
		}
		x.BytesObserved = &v
	}
	x.Exclusions = addNamed(x.Exclusions, o.Exclusions)
}

// addNamed merges counts by name, largest first.
func addNamed(a, b []NamedCount) []NamedCount {
	m := map[string]int64{}
	for _, n := range append(append([]NamedCount{}, a...), b...) {
		m[n.Name] += n.Count
	}
	out := make([]NamedCount, 0, len(m))
	for k, v := range m {
		out = append(out, NamedCount{Name: k, Count: v})
	}
	sortNamed(out)
	return out
}

func sortNamed(l []NamedCount) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Count != l[j].Count {
			return l[i].Count > l[j].Count
		}
		return l[i].Name < l[j].Name
	})
}

// edgeCoverage finds where Tide's own edge figures start and end, and the imported hours before them.
func (e *Engine) edgeCoverage(ctx context.Context) (EdgeCoverage, error) {
	c := EdgeCoverage{HistoricalSources: []string{}}
	// Every zone ever read bounds the start, so imported hours never overlap any zone's estimates;
	// the zones read now bound the end, so a zone no longer configured doesn't hold it back.
	zones := []string{}
	for _, s := range e.Sources {
		if s.Source == domain.SourceEdge && s.Capability != "disabled" {
			zones = append(zones, s.Partition)
		}
	}
	err := e.DB.QueryRow(ctx, `SELECT
		COALESCE((SELECT min(backfill_from) FROM tide.source_state WHERE source = $1), (SELECT min(hour) FROM tide.edge_traffic)),
		COALESCE((SELECT min(window_end) FROM tide.source_state WHERE source = $1 AND (cardinality($2::text[]) = 0 OR partition = ANY($2))),
		  (SELECT max(hour) + interval '1 hour' FROM tide.edge_traffic))`,
		domain.SourceEdge, zones).Scan(&c.DetailedFrom, &c.DetailedTo)
	if err != nil {
		return c, fmt.Errorf("database: reading the edge's coverage: %w", err)
	}
	if c.DetailedFrom != nil {
		f := c.DetailedFrom.UTC().Truncate(time.Hour)
		c.DetailedFrom = &f
	}
	c.DetailedTo = utc(c.DetailedTo)
	hw := historyWhere(c)
	err = e.DB.QueryRow(ctx, `SELECT min(h.hour), max(h.hour) + interval '1 hour', COALESCE(array_agg(DISTINCT h.source), '{}')
		FROM tide.edge_history h WHERE `+hw.sql(), hw.args...).Scan(&c.HistoricalFrom, &c.HistoricalTo, &c.HistoricalSources)
	if err != nil {
		return c, fmt.Errorf("database: reading imported history: %w", err)
	}
	c.HistoricalFrom, c.HistoricalTo = utc(c.HistoricalFrom), utc(c.HistoricalTo)
	return c, nil
}

// historyWhere keeps imported hours (alias h) only before Tide's own edge figures begin, so the two never overlap.
func historyWhere(c EdgeCoverage) *where {
	w := &where{}
	if c.DetailedFrom != nil {
		w.add("h.hour < ?", *c.DetailedFrom)
	}
	return w
}

// bucketStart truncates t to a bucket, in UTC like the database's sessions.
func bucketStart(t time.Time, bucket string) time.Time {
	t = t.UTC()
	switch bucket {
	case "month":
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	case "day":
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t.Truncate(time.Hour)
}

func nextBucket(t time.Time, bucket string) time.Time {
	switch bucket {
	case "month":
		return t.AddDate(0, 1, 0)
	case "day":
		return t.AddDate(0, 0, 1)
	}
	return t.Add(time.Hour)
}

// hostBuckets lays out the range's buckets and what covers each hour of them. Edge hours are the
// hours that start in the range, as everywhere else edge figures are counted.
func hostBuckets(f Filter, c EdgeCoverage, imported map[time.Time]bool, first *time.Time) []HostBucket {
	var out []HostBucket
	firstHour := f.From.UTC().Truncate(time.Hour)
	for start := bucketStart(f.From, f.Bucket); start.Before(f.To); {
		next := nextBucket(start, f.Bucket)
		b := HostBucket{Start: start}
		end := next
		if end.After(f.To) {
			end = f.To
		}
		b.OriginObserved = first != nil && end.After(*first)
		for h := maxTime(start, firstHour); h.Before(next) && h.Before(f.To); h = h.Add(time.Hour) {
			b.Hours++
			switch {
			case c.DetailedFrom != nil && c.DetailedTo != nil && !h.Before(*c.DetailedFrom) && h.Before(*c.DetailedTo):
				b.EdgeHours++
			case imported[h]:
				b.EdgeHours++
				b.HistoricalHours++
			}
		}
		out = append(out, b)
		start = next
	}
	return out
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// hostAcc gathers one host's figures and its points by bucket start.
type hostAcc struct {
	edge                                       HostEdge
	origin                                     HostOrigin
	seenOrigin                                 bool
	edgeProject, historyProject, originProject string
	points                                     map[time.Time]*pointAcc
}

type pointAcc struct {
	edgeReq, edgeIncl, edge5xx, edgeBytes, originReq, origin5xx int64
}

func (a *hostAcc) point(t time.Time) *pointAcc {
	t = t.UTC()
	p := a.points[t]
	if p == nil {
		p = &pointAcc{}
		a.points[t] = p
	}
	return p
}

// Hosts is every hostname's operational traffic in the range: the edge's estimates (Tide's own, or
// imported for the hours before them) and the origin's request lines, each with its exclusions.
func (e *Engine) Hosts(ctx context.Context, f Filter) (Hosts, error) {
	var out Hosts
	if f.Bucket == "" {
		f.Bucket = defaultBucket(f)
	}
	cov, err := e.edgeCoverage(ctx)
	if err != nil {
		return out, err
	}
	out.EdgeCoverage = cov
	first, err := e.firstObservation(ctx)
	if err != nil {
		return out, err
	}
	hw := historyWhere(cov)
	hw.add("h.hour >= date_trunc('hour', ?::timestamptz)", f.From)
	hw.add("h.hour < ?", f.To)
	rows, err := e.DB.Query(ctx, `SELECT DISTINCT h.hour FROM tide.edge_history h WHERE `+hw.sql(), hw.args...)
	if err != nil {
		return out, fmt.Errorf("database: reading imported hours: %w", err)
	}
	hours, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return out, fmt.Errorf("database: reading imported hours: %w", err)
	}
	imported := map[time.Time]bool{}
	for _, h := range hours {
		imported[h.UTC()] = true
	}
	out.Buckets = hostBuckets(f, cov, imported, first)
	edgeKnown, originKnown := false, false
	for _, b := range out.Buckets {
		edgeKnown = edgeKnown || b.EdgeHours > 0
		originKnown = originKnown || b.OriginObserved
	}

	acc := map[string]*hostAcc{}
	host := func(h string) *hostAcc {
		a := acc[h]
		if a == nil {
			a = &hostAcc{points: map[time.Time]*pointAcc{}}
			acc[h] = a
		}
		return a
	}
	for _, h := range f.Hosts {
		host(h)
	}
	if err := e.hostEdge(ctx, f, host); err != nil {
		return out, err
	}
	if err := e.hostHistory(ctx, f, hw, host); err != nil {
		return out, err
	}
	if err := e.hostOrigin(ctx, f, host); err != nil {
		return out, err
	}

	// Origin traffic is unknown, not zero, for a host Tide has never read a request line for.
	var unseen []string
	for h, a := range acc {
		if !a.seenOrigin {
			unseen = append(unseen, h)
		}
	}
	instrumented := map[string]bool{}
	if originKnown && len(unseen) > 0 {
		rows, err := e.DB.Query(ctx, `SELECT h FROM unnest($1::text[]) h
			WHERE EXISTS (SELECT 1 FROM tide.events e WHERE e.host = h AND e.kind = 'http')`, unseen)
		if err != nil {
			return out, fmt.Errorf("database: finding hosts seen at the origin: %w", err)
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return out, fmt.Errorf("database: finding hosts seen at the origin: %w", err)
		}
		for _, h := range list {
			instrumented[h] = true
		}
	}

	out.Hosts = make([]HostTraffic, 0, len(acc))
	out.Totals.Trend = []HostPoint{}
	totalPoints := map[time.Time]*pointAcc{}
	if edgeKnown {
		out.Totals.Edge = &HostEdge{Exclusions: []NamedCount{}}
	}
	if originKnown {
		out.Totals.Origin = &HostOrigin{Exclusions: []NamedCount{}}
	}
	type projAcc struct {
		p      HostProject
		points map[time.Time]*pointAcc
	}
	projects := map[string]*projAcc{}
	policies, err := e.hostPolicies(ctx)
	if err != nil {
		return out, err
	}
	for name, a := range acc {
		ht := HostTraffic{Host: name}
		if p, ok := policies[name]; ok {
			ht.Analytics = &p
		} else if p, ok := policies[strings.TrimPrefix(name, "www.")]; ok {
			ht.Analytics = &p
		}
		for _, p := range []string{a.edgeProject, a.historyProject, a.originProject} {
			if p != "" {
				ht.Project = &p
				break
			}
		}
		if edgeKnown {
			x := a.edge
			if x.Exclusions == nil {
				x.Exclusions = []NamedCount{}
			}
			sortNamed(x.Exclusions)
			ht.Edge = &x
			out.Totals.Edge.add(&x)
		}
		if originKnown && (a.seenOrigin || instrumented[name]) {
			x := a.origin
			if x.Exclusions == nil {
				x.Exclusions = []NamedCount{}
			}
			sortNamed(x.Exclusions)
			ht.Origin = &x
			out.Totals.Origin.add(&x)
		}
		ht.Trend = hostTrend(a.points, out.Buckets, ht.Origin != nil)
		mergePoints(totalPoints, a.points)
		if a.edge.Requests > 0 || a.origin.Requests > 0 {
			out.Totals.Hosts++
		}
		if ht.Project != nil {
			pa := projects[*ht.Project]
			if pa == nil {
				pa = &projAcc{p: HostProject{ID: *ht.Project, Name: *ht.Project, Aliases: []string{}, Hosts: []string{}}, points: map[time.Time]*pointAcc{}}
				if edgeKnown {
					pa.p.Edge = &HostEdge{Exclusions: []NamedCount{}}
				}
				projects[*ht.Project] = pa
			}
			pa.p.Hosts = append(pa.p.Hosts, name)
			if ht.Edge != nil {
				pa.p.Edge.add(ht.Edge)
			}
			if ht.Origin != nil {
				if pa.p.Origin == nil {
					pa.p.Origin = &HostOrigin{Exclusions: []NamedCount{}}
				}
				pa.p.Origin.add(ht.Origin)
			}
			mergePoints(pa.points, a.points)
		}
		out.Hosts = append(out.Hosts, ht)
	}
	sort.Slice(out.Hosts, func(i, j int) bool {
		a, b := out.Hosts[i], out.Hosts[j]
		if x, y := edgeReq(a.Edge), edgeReq(b.Edge); x != y {
			return x > y
		}
		if x, y := originReq(a.Origin), originReq(b.Origin); x != y {
			return x > y
		}
		return a.Host < b.Host
	})
	out.Totals.Trend = hostTrend(totalPoints, out.Buckets, out.Totals.Origin != nil)
	finishTotals(out.Totals.Edge)

	out.Projects = make([]HostProject, 0, len(projects))
	if len(projects) > 0 {
		ids := make([]string, 0, len(projects))
		for id := range projects {
			ids = append(ids, id)
		}
		rows, err := e.DB.Query(ctx, `SELECT p.id, p.name,
			COALESCE((SELECT array_agg(alias ORDER BY alias) FROM tide.project_aliases a WHERE a.project_id = p.id), '{}')
			FROM tide.projects p WHERE p.id = ANY($1)`, ids)
		if err != nil {
			return out, fmt.Errorf("database: reading project names: %w", err)
		}
		for rows.Next() {
			var id, name string
			var aliases []string
			if err := rows.Scan(&id, &name, &aliases); err != nil {
				rows.Close()
				return out, fmt.Errorf("database: reading project names: %w", err)
			}
			projects[id].p.Name, projects[id].p.Aliases = name, aliases
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, fmt.Errorf("database: reading project names: %w", err)
		}
	}
	for _, pa := range projects {
		sort.Strings(pa.p.Hosts)
		finishTotals(pa.p.Edge)
		pa.p.Trend = hostTrend(pa.points, out.Buckets, pa.p.Origin != nil)
		out.Projects = append(out.Projects, pa.p)
	}
	sort.Slice(out.Projects, func(i, j int) bool {
		a, b := out.Projects[i], out.Projects[j]
		if x, y := edgeReq(a.Edge), edgeReq(b.Edge); x != y {
			return x > y
		}
		if x, y := originReq(a.Origin), originReq(b.Origin); x != y {
			return x > y
		}
		return a.ID < b.ID
	})
	for i := range out.Hosts {
		finishTotals(out.Hosts[i].Edge)
	}
	return out, nil
}

func edgeReq(x *HostEdge) int64 {
	if x == nil {
		return -1
	}
	return x.Requests
}

func originReq(x *HostOrigin) int64 {
	if x == nil {
		return -1
	}
	return x.Requests
}

// finishTotals turns the weighted sample sum into a mean over Tide's own estimates.
func finishTotals(x *HostEdge) {
	if x == nil {
		return
	}
	x.SampleInterval = nil
	if own := x.Requests - x.Historical; own > 0 && x.weightedSample > 0 {
		m := x.weightedSample / float64(own)
		x.SampleInterval = &m
	}
}

func mergePoints(dst, src map[time.Time]*pointAcc) {
	for t, p := range src {
		d := dst[t]
		if d == nil {
			d = &pointAcc{}
			dst[t] = d
		}
		d.edgeReq += p.edgeReq
		d.edgeIncl += p.edgeIncl
		d.edge5xx += p.edge5xx
		d.edgeBytes += p.edgeBytes
		d.originReq += p.originReq
		d.origin5xx += p.origin5xx
	}
}

// hostTrend lists the buckets with traffic, each value null where its source doesn't cover the bucket.
func hostTrend(points map[time.Time]*pointAcc, buckets []HostBucket, origin bool) []HostPoint {
	out := []HostPoint{}
	for _, b := range buckets {
		p := points[b.Start]
		if p == nil {
			continue
		}
		x := HostPoint{Start: b.Start}
		v := *p
		if b.EdgeHours > 0 {
			x.EdgeRequests, x.Edge5xx, x.EdgeBytes = &v.edgeReq, &v.edge5xx, &v.edgeBytes
		}
		if b.EdgeHours > b.HistoricalHours {
			x.EdgeIncluded = &v.edgeIncl
		}
		if origin && b.OriginObserved {
			x.OriginRequests, x.Origin5xx = &v.originReq, &v.origin5xx
		}
		out = append(out, x)
	}
	return out
}

// hostEdge reads Tide's own edge estimates per host and bucket, and their exclusions.
func (e *Engine) hostEdge(ctx context.Context, f Filter, host func(string) *hostAcc) error {
	w := &where{}
	w.add("x.hour >= date_trunc('hour', ?::timestamptz)", f.From)
	w.add("x.hour < ?", f.To)
	if f.Project != "" {
		w.add("x.project_id = ?", f.Project)
	}
	if len(f.Hosts) > 0 {
		w.add("x.host = ANY(?)", f.Hosts)
	}
	n := len(w.args)
	rows, err := e.DB.Query(ctx, fmt.Sprintf(`SELECT x.host, date_trunc($%d, x.hour), COALESCE(max(x.project_id), ''),
		sum(x.requests)::bigint, COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE %s), 0)::bigint, %s,
		sum(x.bytes)::bigint, sum(x.sample_interval::float8 * x.requests)::float8
		FROM tide.edge_traffic x WHERE %s GROUP BY 1, 2 ORDER BY 1, 2`, n+1, cachedSQL, statusSQL("sum(x.requests)", "x.status"), w.sql()),
		append(w.args, f.Bucket)...)
	if err != nil {
		return fmt.Errorf("database: counting edge traffic per host: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h, project string
		var start time.Time
		var x HostEdge
		dest := append([]any{&h, &start, &project, &x.Requests, &x.Included, &x.ServedFromCache}, x.Statuses.dest()...)
		if err := rows.Scan(append(dest, &x.Bytes, &x.weightedSample)...); err != nil {
			return fmt.Errorf("database: counting edge traffic per host: %w", err)
		}
		x.Excluded = x.Requests - x.Included
		a := host(h)
		a.edge.add(&x)
		if project != "" {
			a.edgeProject = project
		}
		p := a.point(start)
		p.edgeReq += x.Requests
		p.edgeIncl += x.Included
		p.edge5xx += x.Statuses.S5xx
		p.edgeBytes += x.Bytes
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: counting edge traffic per host: %w", err)
	}
	rows.Close()
	w.add("x.excluded")
	// Rows stored before reasons were kept say unknown until a rebuild.
	xr, err := e.DB.Query(ctx, `SELECT x.host, COALESCE(x.exclusion, 'unknown'), sum(x.requests)::bigint FROM tide.edge_traffic x
		WHERE `+w.sql()+` GROUP BY 1, 2`, w.args...)
	if err != nil {
		return fmt.Errorf("database: counting edge exclusions per host: %w", err)
	}
	defer xr.Close()
	for xr.Next() {
		var h string
		var nc NamedCount
		if err := xr.Scan(&h, &nc.Name, &nc.Count); err != nil {
			return fmt.Errorf("database: counting edge exclusions per host: %w", err)
		}
		a := host(h)
		a.edge.Exclusions = append(a.edge.Exclusions, nc)
	}
	return xr.Err()
}

// hostHistory reads the imported hours per host and bucket: requests, 5xx answers and bytes only.
func (e *Engine) hostHistory(ctx context.Context, f Filter, hw *where, host func(string) *hostAcc) error {
	w := &where{conds: append([]string{}, hw.conds...), args: append([]any{}, hw.args...)}
	if f.Project != "" {
		w.add("h.project_id = ?", f.Project)
	}
	if len(f.Hosts) > 0 {
		w.add("h.host = ANY(?)", f.Hosts)
	}
	n := len(w.args)
	rows, err := e.DB.Query(ctx, fmt.Sprintf(`SELECT h.host, date_trunc($%d, h.hour), COALESCE(max(h.project_id), ''),
		sum(h.requests)::bigint, sum(h.errors_5xx)::bigint, sum(h.bytes)::bigint
		FROM tide.edge_history h WHERE %s GROUP BY 1, 2 ORDER BY 1, 2`, n+1, w.sql()), append(w.args, f.Bucket)...)
	if err != nil {
		return fmt.Errorf("database: counting imported traffic per host: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h, project string
		var start time.Time
		var req, e5, bytes int64
		if err := rows.Scan(&h, &start, &project, &req, &e5, &bytes); err != nil {
			return fmt.Errorf("database: counting imported traffic per host: %w", err)
		}
		// An estimate of 5xx answers above the hour's requests can't be split further: it's all 5xx.
		e5 = min(e5, req)
		a := host(h)
		a.edge.add(&HostEdge{Requests: req, Historical: req, Bytes: bytes, Statuses: StatusClasses{S5xx: e5, Unknown: req - e5}})
		if project != "" {
			a.historyProject = project
		}
		p := a.point(start)
		p.edgeReq += req
		p.edge5xx += e5
		p.edgeBytes += bytes
	}
	return rows.Err()
}

// hostOrigin reads every request line per host and bucket, excluded ones included, and their exclusions.
func (e *Engine) hostOrigin(ctx context.Context, f Filter, host func(string) *hostAcc) error {
	w := &where{}
	w.add("e.occurred_at >= ?", f.From)
	w.add("e.occurred_at < ?", f.To)
	w.add("e.kind = 'http' AND e.host IS NOT NULL")
	if f.Project != "" {
		w.add("e.project_id = ?", f.Project)
	}
	if len(f.Hosts) > 0 {
		w.add("e.host = ANY(?)", f.Hosts)
	}
	n := len(w.args)
	rows, err := e.DB.Query(ctx, fmt.Sprintf(`SELECT e.host, date_trunc($%d, e.occurred_at), COALESCE(max(e.project_id), ''),
		count(*), count(*) FILTER (WHERE e.excluded IS NULL), %s, sum(e.origin_bytes)::bigint, count(e.origin_bytes)
		FROM tide.events e WHERE %s GROUP BY 1, 2 ORDER BY 1, 2`, n+1, statusSQL("count(*)", "e.status"), w.sql()), append(w.args, f.Bucket)...)
	if err != nil {
		return fmt.Errorf("database: counting origin traffic per host: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h, project string
		var start time.Time
		var x HostOrigin
		dest := append([]any{&h, &start, &project, &x.Requests, &x.Included}, x.Statuses.dest()...)
		if err := rows.Scan(append(dest, &x.BytesObserved, &x.BytesSamples)...); err != nil {
			return fmt.Errorf("database: counting origin traffic per host: %w", err)
		}
		x.Excluded = x.Requests - x.Included
		a := host(h)
		a.seenOrigin = true
		a.origin.add(&x)
		if project != "" {
			a.originProject = project
		}
		p := a.point(start)
		p.originReq += x.Requests
		p.origin5xx += x.Statuses.S5xx
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: counting origin traffic per host: %w", err)
	}
	rows.Close()
	w.add("e.excluded IS NOT NULL")
	xr, err := e.DB.Query(ctx, `SELECT e.host, e.excluded, count(*) FROM tide.events e WHERE `+w.sql()+` GROUP BY 1, 2`, w.args...)
	if err != nil {
		return fmt.Errorf("database: counting origin exclusions per host: %w", err)
	}
	defer xr.Close()
	for xr.Next() {
		var h string
		var nc NamedCount
		if err := xr.Scan(&h, &nc.Name, &nc.Count); err != nil {
			return fmt.Errorf("database: counting origin exclusions per host: %w", err)
		}
		a := host(h)
		a.origin.Exclusions = append(a.origin.Exclusions, nc)
	}
	return xr.Err()
}

// hostPolicies is each owned hostname's analytics policy now.
func (e *Engine) hostPolicies(ctx context.Context) (map[string]string, error) {
	rows, err := e.DB.Query(ctx, `SELECT DISTINCT ON (host) host, analytics FROM tide.host_owners ORDER BY host, since DESC`)
	if err != nil {
		return nil, fmt.Errorf("database: reading hostname policies: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var h, p string
		if err := rows.Scan(&h, &p); err != nil {
			return nil, fmt.Errorf("database: reading hostname policies: %w", err)
		}
		out[h] = p
	}
	return out, rows.Err()
}
