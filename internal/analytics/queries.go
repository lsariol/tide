package analytics

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
)

// httpCanonical is a canonical, non-excluded request.
const httpCanonical = "e.kind = 'http' AND e.excluded IS NULL"

// browserOnly is an event from a mainstream browser that declared no automation; engagement
// counts only these. Other and unknown clients are almost always scripts, or lines that never
// recorded the client, and are counted apart.
const browserOnly = "e.ua_class = 'browser'"

// pageView is a browser's page view.
const pageView = "e.is_page_view AND " + browserOnly

// engagedSession is a browser's session with a page view: a session of only failed requests, API
// calls or assets isn't engagement, and its entry page would be no page at all.
const engagedSession = "s.traffic_class = 'browser' AND s.page_views > 0"

// classDependent reports a filter whose request counts need the client's class to exist.
func classDependent(f Filter) bool {
	return f.Traffic != "" || f.Agent != "" || f.Category != "" || f.Verification != ""
}

func change(cur int64, prev *int64) Change {
	c := Change{Current: cur, Previous: prev}
	if prev != nil && *prev > 0 {
		r := float64(cur-*prev) / float64(*prev)
		c.Ratio = &r
	}
	return c
}

// defaultBucket is hours for two days or less, days otherwise.
func defaultBucket(f Filter) string {
	if f.To.Sub(f.From) <= 48*time.Hour {
		return "hour"
	}
	return "day"
}

// totalsResult is the range's counts and the period's before it.
type totalsResult struct {
	requests, automated, pageViews, sessions Change
}

// totals counts requests, automated requests, page views and sessions for the range and the period before it.
func (e *Engine) totals(ctx context.Context, f Filter) (totalsResult, error) {
	var t totalsResult
	d := f.To.Sub(f.From)
	prevFrom := f.From.Add(-d)
	w := eventWhere(f, prevFrom, f.To)
	split := len(w.args) + 1
	w.args = append(w.args, f.From)
	var cr, ca, cp, pr, pa, pp int64
	err := e.DB.QueryRow(ctx, fmt.Sprintf(`SELECT
		count(*) FILTER (WHERE %[1]s AND e.occurred_at >= $%[2]d),
		count(*) FILTER (WHERE %[1]s AND e.ua_class = 'automated' AND e.occurred_at >= $%[2]d),
		count(*) FILTER (WHERE %[4]s AND e.occurred_at >= $%[2]d),
		count(*) FILTER (WHERE %[1]s AND e.occurred_at < $%[2]d),
		count(*) FILTER (WHERE %[1]s AND e.ua_class = 'automated' AND e.occurred_at < $%[2]d),
		count(*) FILTER (WHERE %[4]s AND e.occurred_at < $%[2]d)
		FROM tide.events e WHERE %[3]s`, httpCanonical, split, w.sql(), pageView), w.args...).Scan(&cr, &ca, &cp, &pr, &pa, &pp)
	if err != nil {
		return t, fmt.Errorf("database: counting requests: %w", err)
	}
	sw := sessionWhere(f, prevFrom, f.To)
	sw.add(engagedSession)
	sSplit := len(sw.args) + 1
	sw.args = append(sw.args, f.From)
	var cs, ps int64
	err = e.DB.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FILTER (WHERE s.started_at >= $%[1]d), count(*) FILTER (WHERE s.started_at < $%[1]d)
		FROM tide.sessions s WHERE %[2]s`, sSplit, sw.sql()), sw.args...).Scan(&cs, &ps)
	if err != nil {
		return t, fmt.Errorf("database: counting sessions: %w", err)
	}
	// The previous period only compares when every project in the filter was measured all through
	// it: requests from its first request line, classes and engagement from its first canonical one.
	ks, err := e.knownFrom(ctx, f)
	if err != nil {
		return t, err
	}
	reqFrom := ks.requestsAll
	if classDependent(f) {
		reqFrom = ks.classifiedAll
	}
	ptr := func(since *time.Time, v int64) *int64 {
		if since == nil || since.After(prevFrom) {
			return nil
		}
		return &v
	}
	return totalsResult{change(cr, ptr(reqFrom, pr)), change(ca, ptr(ks.classifiedAll, pa)), change(cp, ptr(ks.classifiedAll, pp)),
		change(cs, ptr(ks.classifiedAll, ps))}, nil
}

// Overview is the ecosystem summary for the range.
func (e *Engine) Overview(ctx context.Context, f Filter) (Overview, error) {
	var o Overview
	t, err := e.totals(ctx, f)
	if err != nil {
		return o, err
	}
	o.Requests, o.Engagement.PageViews, o.Engagement.Sessions, o.Automated.Requests = t.requests, t.pageViews, t.sessions, t.automated
	if t.requests.Current > 0 {
		share := float64(t.automated.Current) / float64(t.requests.Current)
		o.Automated.Share = &share
	}
	bl := f
	bl.Traffic = "browser"
	if o.Engagement.Visitors, err = e.Visitors(ctx, bl, f.From, f.To); err != nil {
		return o, err
	}
	sw := sessionWhere(f, f.From, f.To)
	sw.add(engagedSession)
	err = e.DB.QueryRow(ctx, `SELECT avg(s.page_views)::float8, (count(*) FILTER (WHERE s.page_views = 1))::float8 / NULLIF(count(*), 0),
		percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM s.ended_at - s.started_at))
		FROM tide.sessions s WHERE `+sw.sql(), sw.args...).Scan(&o.Engagement.PagesPerSession, &o.Engagement.BounceRate, &o.Engagement.MedianDurationS)
	if err != nil {
		return o, fmt.Errorf("database: measuring sessions: %w", err)
	}
	w := eventWhere(f, f.From, f.To)
	err = e.DB.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE `+httpCanonical+` AND e.ua_class = 'browser'),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.ua_class = 'other'),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.ua_class = 'unknown'),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.visitor_id IS NULL),
		count(*) FILTER (WHERE e.kind = 'http' AND e.excluded IS NOT NULL),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.status >= 500),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.status BETWEEN 400 AND 499),
		count(*) FILTER (WHERE e.kind = 'auth'),
		count(*) FILTER (WHERE e.kind = 'security'),
		count(*) FILTER (WHERE `+automatedSQL+` AND e.agent_category IN `+aiCategories+`),
		count(DISTINCT e.agent_id) FILTER (WHERE `+automatedSQL+`),
		count(*) FILTER (WHERE `+automatedSQL+` AND e.agent_verification = 'verified'),
		count(*) FILTER (WHERE `+automatedSQL+` AND e.agent_verification = 'failed'),
		count(*) FILTER (WHERE `+automatedSQL+` AND e.agent_verification = 'unverified'),
		count(*) FILTER (WHERE `+automatedSQL+` AND e.agent_id IS NULL),
		count(*) FILTER (WHERE `+httpCanonical+` AND e.is_page_view AND e.ua_class IN ('other', 'unknown'))
		FROM tide.events e WHERE `+w.sql(), w.args...).Scan(&o.TrafficClasses.Browser, &o.TrafficClasses.Other, &o.TrafficClasses.Unknown,
		&o.Unassociated, &o.Excluded, &o.ServerErrors, &o.ClientErrors, &o.AuthDecisions, &o.SecurityEvts,
		&o.Automated.AIRequests, &o.Automated.Agents, &o.Automated.Verified, &o.Automated.Failed, &o.Automated.Unverified, &o.Automated.Unidentified,
		&o.Engagement.UnclassifiedPageViews)
	if err != nil {
		return o, fmt.Errorf("database: counting the overview: %w", err)
	}
	o.TrafficClasses.Automated = t.automated.Current
	aw := eventWhere(f, f.From, f.To)
	aw.add(automatedSQL)
	agents, err := e.agentStats(ctx, aw, 5)
	if err != nil {
		return o, err
	}
	o.Automated.TopAgents = make([]AgentCount, 0, len(agents))
	for _, a := range agents {
		o.Automated.TopAgents = append(o.Automated.TopAgents, AgentCount{ID: a.Agent.ID, Name: a.Agent.Name, Operator: a.Agent.Operator,
			Category: a.Agent.Category, Requests: a.Requests})
	}
	if o.Automated.Categories, err = e.named(ctx, `SELECT e.agent_category, count(*) FROM tide.events e WHERE `+aw.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1`, aw.args...); err != nil {
		return o, err
	}
	if o.AIReferrals, err = e.aiReferrals(ctx, f); err != nil {
		return o, err
	}
	if o.Edge, err = e.EdgeBrief(ctx, f); err != nil {
		return o, err
	}
	if o.TopProjects, err = e.projectStats(ctx, f, 10); err != nil {
		return o, err
	}
	if o.TopReferrers, err = e.externalReferrers(ctx, f, 10); err != nil {
		return o, err
	}
	if f.Bucket == "" {
		f.Bucket = defaultBucket(f)
	}
	o.Trend, err = e.buckets(ctx, f)
	return o, err
}

// buckets counts per hour, day or month, null where the filter's figures aren't known yet.
func (e *Engine) buckets(ctx context.Context, f Filter) ([]Bucket, error) {
	ks, err := e.knownFrom(ctx, f)
	if err != nil {
		return nil, err
	}
	reqFrom := ks.requests
	if classDependent(f) {
		reqFrom = ks.classified
	}
	w := eventWhere(f, f.From, f.To)
	n := len(w.args)
	args := append(w.args, f.Bucket, "1 "+f.Bucket)
	// Grouping by bucket and visitor first lets Postgres hash instead of sorting every event.
	q := fmt.Sprintf(`WITH b AS (
		  SELECT generate_series(date_trunc($%[1]d, $1::timestamptz), $2::timestamptz - interval '1 microsecond', $%[2]d::interval) AS start),
		bv AS (
		  SELECT date_trunc($%[1]d, e.occurred_at) AS start, e.visitor_id,
		    count(*) FILTER (WHERE %[3]s) AS req,
		    count(*) FILTER (WHERE %[3]s AND e.ua_class = 'automated') AS auto,
		    count(*) FILTER (WHERE %[5]s) AS pv,
		    bool_or(%[5]s AND e.excluded IS NULL) AS vis,
		    count(*) FILTER (WHERE %[3]s AND e.status BETWEEN 400 AND 499) AS e4,
		    count(*) FILTER (WHERE %[3]s AND e.status >= 500) AS e5
		  FROM tide.events e WHERE %[4]s GROUP BY 1, 2),
		c AS (
		  SELECT start, sum(req) AS req, sum(auto) AS auto, sum(pv) AS pv, count(*) FILTER (WHERE visitor_id IS NOT NULL AND vis) AS vis,
		    sum(e4) AS e4, sum(e5) AS e5
		  FROM bv GROUP BY start)
		SELECT b.start, COALESCE(c.req, 0)::bigint, COALESCE(c.auto, 0)::bigint, COALESCE(c.pv, 0)::bigint, COALESCE(c.vis, 0),
		  COALESCE(c.e4, 0)::bigint, COALESCE(c.e5, 0)::bigint
		FROM b LEFT JOIN c ON c.start = b.start ORDER BY b.start`, n+1, n+2, httpCanonical, w.sql(), pageView)
	rows, err := e.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting buckets: %w", err)
	}
	type raw struct {
		start                          time.Time
		req, auto, pv, vis, e4xx, e5xx int64
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (raw, error) {
		var x raw
		return x, r.Scan(&x.start, &x.req, &x.auto, &x.pv, &x.vis, &x.e4xx, &x.e5xx)
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting buckets: %w", err)
	}
	sw := sessionWhere(f, f.From, f.To)
	sw.add(engagedSession)
	sn := len(sw.args)
	srows, err := e.DB.Query(ctx, fmt.Sprintf(`SELECT date_trunc($%d, s.started_at), count(*) FROM tide.sessions s WHERE %s GROUP BY 1`, sn+1, sw.sql()), append(sw.args, f.Bucket)...)
	if err != nil {
		return nil, fmt.Errorf("database: counting sessions per bucket: %w", err)
	}
	sessions := map[time.Time]int64{}
	for srows.Next() {
		var t time.Time
		var c int64
		if err := srows.Scan(&t, &c); err != nil {
			srows.Close()
			return nil, err
		}
		sessions[t.UTC()] = c
	}
	srows.Close()
	out := make([]Bucket, 0, len(list))
	for i, x := range list {
		b := Bucket{Start: x.start.UTC()}
		end := f.To
		if i+1 < len(list) {
			end = list[i+1].start
		}
		if reqFrom != nil && end.After(*reqFrom) {
			b.Requests, b.Errors4xx, b.Errors5xx = &x.req, &x.e4xx, &x.e5xx
		}
		if ks.classified != nil && end.After(*ks.classified) {
			s := sessions[b.Start]
			b.Automated, b.PageViews, b.Visitors, b.Sessions = &x.auto, &x.pv, &x.vis, &s
		}
		out = append(out, b)
	}
	return out, nil
}

// projectStats is per-project counts, most requests first.
func (e *Engine) projectStats(ctx context.Context, f Filter, limit int) ([]ProjectStats, error) {
	w := eventWhere(f, f.From, f.To)
	w.add("e.project_id IS NOT NULL")
	rows, err := e.DB.Query(ctx, `WITH pv AS (
		  SELECT e.project_id, e.visitor_id,
		    count(*) FILTER (WHERE `+httpCanonical+`) AS req, count(*) FILTER (WHERE `+automatedSQL+`) AS auto,
		    count(*) FILTER (WHERE `+pageView+`) AS pv,
		    bool_or(`+pageView+` AND e.excluded IS NULL) AS vis,
		    count(*) FILTER (WHERE `+httpCanonical+` AND e.status >= 500) AS e5
		  FROM tide.events e WHERE `+w.sql()+` GROUP BY 1, 2)
		SELECT x.project_id, COALESCE(p.name, x.project_id), sum(x.req)::bigint, sum(x.auto)::bigint, sum(x.pv)::bigint,
		  count(*) FILTER (WHERE x.visitor_id IS NOT NULL AND x.vis), sum(x.e5)::bigint
		FROM pv x LEFT JOIN tide.projects p ON p.id = x.project_id
		GROUP BY x.project_id, p.name ORDER BY 3 DESC, 1 LIMIT `+fmt.Sprint(limit), w.args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting projects: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ProjectStats, error) {
		var p ProjectStats
		return p, r.Scan(&p.ID, &p.Name, &p.Requests, &p.Automated, &p.PageViews, &p.Visitors, &p.Errors5xx)
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting projects: %w", err)
	}
	for i := range list {
		if err := e.DB.QueryRow(ctx, `SELECT count(*) FROM tide.sessions s WHERE s.started_at >= $1 AND s.started_at < $2 AND $3 = ANY(s.projects)
			AND `+engagedSession, f.From, f.To, list[i].ID).Scan(&list[i].Sessions); err != nil {
			return nil, fmt.Errorf("database: counting a project's sessions: %w", err)
		}
	}
	return list, nil
}

// ownReferrer is SQL that's true when a session's referrer host is one of Spark's own: its entry
// host, a hostname a project has had, or a zone's host, each with or without "www.".
func (e *Engine) ownReferrer(w *where) string {
	// Never NULL: NOT over a NULL list would drop every row.
	w.args = append(w.args, append([]string{}, e.OwnHosts...))
	const bare = `regexp_replace(%s, '^www\.', '')`
	ref := fmt.Sprintf(bare, "s.referrer_host")
	return fmt.Sprintf(`(%[1]s = %[2]s OR %[1]s = ANY($%[3]d::text[])
		OR %[1]s IN (SELECT %[4]s FROM tide.host_owners))`,
		ref, fmt.Sprintf(bare, "COALESCE(s.entry_host, '')"), len(w.args), fmt.Sprintf(bare, "host"))
}

// referrers counts browsers' sessions with a page view by referrer host, Spark's own (internal) or not.
func (e *Engine) referrers(ctx context.Context, f Filter, internal bool, limit int) ([]NamedCount, error) {
	w := sessionWhere(f, f.From, f.To)
	w.add(engagedSession + " AND s.referrer_host IS NOT NULL")
	own := e.ownReferrer(w)
	if !internal {
		own = "NOT " + own
	}
	w.add(own)
	return e.named(ctx, `SELECT s.referrer_host, count(*) FROM tide.sessions s WHERE `+w.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT `+fmt.Sprint(limit), w.args...)
}

func (e *Engine) externalReferrers(ctx context.Context, f Filter, limit int) ([]NamedCount, error) {
	return e.referrers(ctx, f, false, limit)
}

func (e *Engine) named(ctx context.Context, q string, args ...any) ([]NamedCount, error) {
	rows, err := e.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (NamedCount, error) {
		var n NamedCount
		var name *string
		err := r.Scan(&name, &n.Count)
		n.Name = "unknown"
		if name != nil && *name != "" {
			n.Name = *name
		}
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if list == nil {
		list = []NamedCount{}
	}
	return list, nil
}

// Traffic is the range's requests in buckets, with their breakdowns.
func (e *Engine) Traffic(ctx context.Context, f Filter) (Traffic, error) {
	var t Traffic
	var err error
	if f.Bucket == "" {
		f.Bucket = defaultBucket(f)
	}
	if t.Buckets, err = e.buckets(ctx, f); err != nil {
		return t, err
	}
	xw := eventWhere(f, f.From, f.To)
	xw.add("e.kind = 'http' AND e.excluded IS NOT NULL")
	if t.Exclusions, err = e.named(ctx, `SELECT e.excluded, count(*) FROM tide.events e WHERE `+xw.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1`, xw.args...); err != nil {
		return t, err
	}
	w := eventWhere(f, f.From, f.To)
	w.add(httpCanonical)
	base := ` FROM tide.events e WHERE ` + w.sql()
	if t.Methods, err = e.named(ctx, `SELECT e.method, count(*)`+base+` GROUP BY 1 ORDER BY 2 DESC, 1`, w.args...); err != nil {
		return t, err
	}
	if t.Statuses, err = e.named(ctx, `SELECT CASE WHEN e.status IS NULL THEN 'unknown' ELSE (e.status / 100)::text || 'xx' END, count(*)`+base+` GROUP BY 1 ORDER BY 1`, w.args...); err != nil {
		return t, err
	}
	err = e.DB.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE e.ua_class = 'browser'), count(*) FILTER (WHERE e.ua_class = 'automated'),
		count(*) FILTER (WHERE e.ua_class = 'other'), count(*) FILTER (WHERE e.ua_class IS NULL OR e.ua_class = 'unknown'),
		count(*) FILTER (WHERE e.client_basis = 'user_agent'), count(*) FILTER (WHERE e.client_basis = 'historical'),
		count(*) FILTER (WHERE e.client_basis = 'not_logged'), count(*) FILTER (WHERE e.client_basis = 'none'),
		count(e.duration_ms) FILTER (WHERE e.has_origin),
		percentile_cont(0.5) WITHIN GROUP (ORDER BY e.duration_ms) FILTER (WHERE e.has_origin),
		percentile_cont(0.95) WITHIN GROUP (ORDER BY e.duration_ms) FILTER (WHERE e.has_origin),
		percentile_cont(0.99) WITHIN GROUP (ORDER BY e.duration_ms) FILTER (WHERE e.has_origin),
		sum(e.origin_bytes), count(e.origin_bytes)`+base, w.args...).Scan(
		&t.Classes.Browser, &t.Classes.Automated, &t.Classes.Other, &t.Classes.Unknown,
		&t.Basis.UserAgent, &t.Basis.Historical, &t.Basis.NotLogged, &t.Basis.None,
		&t.Latency.Samples, &t.Latency.P50, &t.Latency.P95, &t.Latency.P99, &t.Bytes.Origin, &t.Bytes.OriginSamples)
	if err != nil {
		return t, fmt.Errorf("database: measuring traffic: %w", err)
	}
	// Audience counts visitors, the same ones as engagement: each visitor with a page view, once per
	// browser family, system and country it used.
	mw := eventWhere(f, f.From, f.To)
	mw.add("e.visitor_id IS NOT NULL AND e.excluded IS NULL AND " + pageView)
	mbase := ` FROM tide.events e WHERE ` + mw.sql() + ` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`
	for _, q := range []struct {
		col string
		dst *[]NamedCount
	}{{"e.ua_browser", &t.Audience.Browsers}, {"e.ua_os", &t.Audience.Systems}, {"e.country", &t.Audience.Countries}} {
		if *q.dst, err = e.named(ctx, `SELECT `+q.col+`, count(DISTINCT e.visitor_id)`+mbase, mw.args...); err != nil {
			return t, err
		}
	}
	if t.Routes, t.FailingRoutes, err = e.routes(ctx, base, w.args); err != nil {
		return t, err
	}
	t.Edge, err = e.Edge(ctx, f)
	return t, err
}

// The status classes a client got, as SQL aggregates over events.
const (
	responses4xx = `count(*) FILTER (WHERE e.status BETWEEN 400 AND 499)`
	responses5xx = `count(*) FILTER (WHERE e.status BETWEEN 500 AND 599)`
)

// routes is the most requested paths, pages only, and the paths that failed most, everything
// included, from one pass over the range's requests.
func (e *Engine) routes(ctx context.Context, base string, args []any) (top, failing []RouteStats, err error) {
	// Grouped by the path requested: a route template can stand for many pages, and a catch-all one for every page a service doesn't know.
	const page = `NOT e.static AND NOT e.background`
	rows, err := e.DB.Query(ctx, `WITH g AS (SELECT e.project_id, e.host, COALESCE(e.path, '') AS path,
		mode() WITHIN GROUP (ORDER BY e.route) FILTER (WHERE `+page+`) AS page_route,
		count(*) FILTER (WHERE `+page+`) AS page_n,
		count(*) FILTER (WHERE `+page+` AND `+pageView+`) AS page_views,
		count(*) FILTER (WHERE `+page+` AND e.status BETWEEN 400 AND 499) AS page_4xx,
		count(*) FILTER (WHERE `+page+` AND e.status BETWEEN 500 AND 599) AS page_5xx,
		mode() WITHIN GROUP (ORDER BY e.route) AS route, count(*) AS n,
		count(*) FILTER (WHERE `+pageView+`) AS views, `+responses4xx+` AS r4xx, `+responses5xx+` AS r5xx`+base+`
		GROUP BY 1, 2, 3)
	(SELECT true, project_id, host, path, page_route, page_n, page_views, page_4xx, page_5xx FROM g
	 WHERE page_n > 0 ORDER BY page_n DESC, path, host, project_id LIMIT 20)
	UNION ALL
	(SELECT false, project_id, host, path, route, n, views, r4xx, r5xx FROM g
	 WHERE r4xx + r5xx > 0 ORDER BY r5xx DESC, r4xx DESC, path, host, project_id LIMIT 20)`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("database: counting routes: %w", err)
	}
	defer rows.Close()
	top, failing = []RouteStats{}, []RouteStats{}
	for rows.Next() {
		var isTop bool
		var x RouteStats
		if err := rows.Scan(&isTop, &x.Project, &x.Host, &x.Path, &x.Route, &x.Requests, &x.PageViews, &x.Responses4xx, &x.Responses5xx); err != nil {
			return nil, nil, fmt.Errorf("database: counting routes: %w", err)
		}
		if isTop {
			top = append(top, x)
		} else {
			failing = append(failing, x)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("database: counting routes: %w", err)
	}
	return top, failing, nil
}

// Projects lists every project with its counts in the range.
func (e *Engine) Projects(ctx context.Context, f Filter) ([]ProjectSummary, error) {
	rows, err := e.DB.Query(ctx, `SELECT p.id, p.name, p.origin, p.created_at,
		COALESCE((SELECT array_agg(alias ORDER BY alias) FROM tide.project_aliases a WHERE a.project_id = p.id), '{}'),
		COALESCE((SELECT array_agg(o.host ORDER BY o.host) FROM tide.host_owners o WHERE o.project_id = p.id
		  AND o.since = (SELECT max(n.since) FROM tide.host_owners n WHERE n.host = o.host)), '{}'),
		COALESCE((SELECT array_agg(service ORDER BY service) FROM tide.project_services s WHERE s.project_id = p.id), '{}'),
		`+firstRequest+`, `+firstClassified+`
		FROM tide.projects p ORDER BY p.id`)
	if err != nil {
		return nil, fmt.Errorf("database: listing projects: %w", err)
	}
	projects, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Project, error) {
		var p Project
		in := &p.Instrumentation
		err := r.Scan(&p.ID, &p.Name, &p.Origin, &p.Created, &p.Aliases, &p.Hosts, &p.Services, &in.RequestsFrom, &in.ClassifiedFrom)
		p.Created, in.RequestsFrom, in.ClassifiedFrom = p.Created.UTC(), utc(in.RequestsFrom), utc(in.ClassifiedFrom)
		switch {
		case in.ClassifiedFrom != nil:
			in.State = "canonical"
		case in.RequestsFrom != nil:
			in.State = "legacy"
		default:
			in.State = "none"
		}
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("database: listing projects: %w", err)
	}
	stats, err := e.projectStats(ctx, f, 1000)
	if err != nil {
		return nil, err
	}
	byID := map[string]ProjectStats{}
	for _, s := range stats {
		byID[s.ID] = s
	}
	out := make([]ProjectSummary, 0, len(projects))
	for _, p := range projects {
		s, ok := byID[p.ID]
		if !ok {
			s = ProjectStats{ID: p.ID, Name: p.Name}
		}
		out = append(out, ProjectSummary{Project: p, Stats: s})
	}
	return out, nil
}

// ResolveProject maps a project ID or an alias to the stable ID.
func (e *Engine) ResolveProject(ctx context.Context, s string) (string, error) {
	var id string
	err := e.DB.QueryRow(ctx, `SELECT id FROM tide.projects WHERE id = $1
		UNION ALL SELECT project_id FROM tide.project_aliases WHERE alias = $1 LIMIT 1`, s).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// ProjectDetail is one project with traffic and its custom events.
func (e *Engine) Project(ctx context.Context, f Filter) (ProjectDetail, error) {
	all, err := e.Projects(ctx, f)
	if err != nil {
		return ProjectDetail{}, err
	}
	for _, sum := range all {
		if sum.Project.ID != f.Project {
			continue
		}
		p := ProjectDetail{Project: sum.Project, Stats: sum.Stats}
		if p.Metrics, err = e.Traffic(ctx, f); err != nil {
			return p, err
		}
		w := eventWhere(f, f.From, f.To)
		w.add("e.kind = 'custom'")
		p.Events, err = e.named(ctx, `SELECT e.event_name || '.' || e.action, count(*) FROM tide.events e WHERE `+w.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, w.args...)
		return p, err
	}
	return ProjectDetail{}, ErrNotFound
}

// VisitorList is visitors active in the range, most recent first.
func (e *Engine) VisitorList(ctx context.Context, f Filter) (List[Visitor], error) {
	c, err := decodeCursor(f.Cursor, "visitors")
	if err != nil {
		return List[Visitor]{}, err
	}
	w := eventWhere(f, f.From, f.To)
	w.add("e.visitor_id IS NOT NULL")
	having := "TRUE"
	if c != nil {
		w.args = append(w.args, c.T, c.ID)
		having = fmt.Sprintf("(max(e.occurred_at), v.id) < ($%d, $%d)", len(w.args)-1, len(w.args))
	}
	rows, err := e.DB.Query(ctx, `SELECT v.id, v.epoch, v.first_seen, v.last_seen, count(*), count(*) FILTER (WHERE e.is_page_view),
		count(DISTINCT e.session_id), COALESCE(array_agg(DISTINCT e.project_id) FILTER (WHERE e.project_id IS NOT NULL), '{}'),
		COALESCE(array_agg(DISTINCT e.ua_class) FILTER (WHERE e.ua_class IS NOT NULL), '{}'),
		COALESCE(array_agg(DISTINCT e.agent_id) FILTER (WHERE e.agent_id IS NOT NULL), '{}'),
		v.ua_class, v.ua_browser, v.ua_os, v.country, max(e.occurred_at)
		FROM tide.events e JOIN tide.visitors v ON v.id = e.visitor_id WHERE `+w.sql()+`
		GROUP BY v.id HAVING `+having+` ORDER BY max(e.occurred_at) DESC, v.id DESC LIMIT `+fmt.Sprint(f.Limit+1), w.args...)
	if err != nil {
		return List[Visitor]{}, fmt.Errorf("database: listing visitors: %w", err)
	}
	type row struct {
		Visitor
		last time.Time
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		err := r.Scan(&x.ID, &x.Window, &x.FirstSeen, &x.LastSeen, &x.Events, &x.PageViews, &x.Sessions, &x.Projects,
			&x.Classes, &x.Agents, &x.Client.Class, &x.Client.Browser, &x.Client.OS, &x.Client.Country, &x.last)
		x.Label = domain.VisitorLabel(x.ID)
		_, x.WindowEnd = domain.EpochBounds(x.Window)
		x.FirstSeen, x.LastSeen = x.FirstSeen.UTC(), x.LastSeen.UTC()
		return x, err
	})
	if err != nil {
		return List[Visitor]{}, fmt.Errorf("database: listing visitors: %w", err)
	}
	out := List[Visitor]{Items: []Visitor{}}
	for i, x := range list {
		if i == f.Limit {
			last := list[i-1]
			out.NextCursor = encodeCursor(last.last, last.ID, "visitors")
			break
		}
		out.Items = append(out.Items, x.Visitor)
	}
	return out, nil
}
