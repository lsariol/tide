package analytics

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
)

// Edge is Cloudflare's hourly estimate of the requests that reached its edge, cached ones
// included. It's a separate measurement from the origin's, extrapolated from a sample, and is
// never added to origin counts. An hour counts when it starts in the range.
type Edge struct {
	Requests        int64        `json:"estimated_requests"`
	Bytes           int64        `json:"estimated_bytes"`
	ServedFromCache int64        `json:"served_from_cache"`
	Excluded        int64        `json:"excluded_requests"`
	Exclusions      []NamedCount `json:"exclusions"`
	Classes         ClassCounts  `json:"traffic_classes"`
	AIRequests      int64        `json:"ai_requests"`
	SampleInterval  *float64     `json:"mean_sample_interval"`
	CacheStatuses   []NamedCount `json:"cache_statuses"`
	Statuses        []NamedCount `json:"status_classes"`
	Agents          []NamedCount `json:"agents"`
	Categories      []NamedCount `json:"agent_categories"`
	Hosts           []NamedCount `json:"hosts"`
	Projects        []NamedCount `json:"projects"`
	Paths           []NamedCount `json:"top_paths"`
	Trend           []EdgeBucket `json:"trend"`
}

// EdgeBucket is one bucket of edge estimates, null before the edge source's first hour.
type EdgeBucket struct {
	Start     time.Time `json:"start"`
	Requests  *int64    `json:"estimated_requests"`
	Automated *int64    `json:"automated_requests"`
	Cached    *int64    `json:"served_from_cache"`
}

// EdgeBrief is the overview's edge summary.
type EdgeBrief struct {
	Requests        int64 `json:"estimated_requests"`
	ServedFromCache int64 `json:"served_from_cache"`
	Automated       int64 `json:"automated_requests"`
	AIRequests      int64 `json:"ai_requests"`
	Bytes           int64 `json:"estimated_bytes"`
	Excluded        int64 `json:"excluded_requests"`
}

// cachedSQL is a cache status Cloudflare answered from its cache.
const cachedSQL = `x.cache_status IN ('hit', 'stale', 'updating', 'revalidated')`

// aiCategories is the AI categories as an SQL list.
var aiCategories = func() string {
	s := "("
	for i, c := range domain.AICategories {
		if i > 0 {
			s += ", "
		}
		s += "'" + c + "'"
	}
	return s + ")"
}()

// edgeEnabled reports a configured edge source.
func (e *Engine) edgeEnabled() bool {
	for _, s := range e.Sources {
		if s.Source == domain.SourceEdge && s.Capability != "disabled" {
			return true
		}
	}
	return false
}

// edgeWhere filters edge rows (alias x): hours starting in the range, and the filters that apply to them.
func edgeWhere(f Filter) *where {
	w := &where{}
	w.add("x.hour >= date_trunc('hour', ?::timestamptz)", f.From)
	w.add("x.hour < ?", f.To)
	if f.Project != "" {
		w.add("x.project_id = ?", f.Project)
	}
	if f.Host != "" {
		w.add("x.host = ?", f.Host)
	}
	if f.Traffic != "" {
		w.add("x.ua_class = ?", f.Traffic)
	}
	if f.Agent != "" {
		w.add("x.agent_id = ?", f.Agent)
	}
	switch f.Category {
	case "":
	case "ai":
		w.add("x.agent_category IN " + aiCategories)
	default:
		w.add("x.agent_category = ?", f.Category)
	}
	return w
}

// EdgeBrief is the edge's totals for the range, or nil without an edge source.
func (e *Engine) EdgeBrief(ctx context.Context, f Filter) (*EdgeBrief, error) {
	if !e.edgeEnabled() {
		return nil, nil
	}
	w := edgeWhere(f)
	var b EdgeBrief
	err := e.DB.QueryRow(ctx, `SELECT COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND `+cachedSQL+`), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.ua_class = 'automated'), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.agent_category IN `+aiCategories+`), 0)::bigint,
		COALESCE(sum(x.bytes) FILTER (WHERE NOT x.excluded), 0)::bigint, COALESCE(sum(x.requests) FILTER (WHERE x.excluded), 0)::bigint
		FROM tide.edge_traffic x WHERE `+w.sql(), w.args...).Scan(&b.Requests, &b.ServedFromCache, &b.Automated, &b.AIRequests, &b.Bytes, &b.Excluded)
	if err != nil {
		return nil, fmt.Errorf("database: summing edge estimates: %w", err)
	}
	return &b, nil
}

// Edge is the edge's estimates for the range with their breakdowns, or nil without an edge source.
func (e *Engine) Edge(ctx context.Context, f Filter) (*Edge, error) {
	if !e.edgeEnabled() {
		return nil, nil
	}
	w := edgeWhere(f)
	var x Edge
	err := e.DB.QueryRow(ctx, `SELECT
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded), 0)::bigint,
		COALESCE(sum(x.bytes) FILTER (WHERE NOT x.excluded), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND `+cachedSQL+`), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE x.excluded), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.ua_class = 'browser'), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.ua_class = 'automated'), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.ua_class = 'other'), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.ua_class = 'unknown'), 0)::bigint,
		COALESCE(sum(x.requests) FILTER (WHERE NOT x.excluded AND x.agent_category IN `+aiCategories+`), 0)::bigint,
		(sum(x.sample_interval * x.requests) FILTER (WHERE NOT x.excluded) / NULLIF(sum(x.requests) FILTER (WHERE NOT x.excluded), 0))::float8
		FROM tide.edge_traffic x WHERE `+w.sql(), w.args...).Scan(&x.Requests, &x.Bytes, &x.ServedFromCache, &x.Excluded,
		&x.Classes.Browser, &x.Classes.Automated, &x.Classes.Other, &x.Classes.Unknown, &x.AIRequests, &x.SampleInterval)
	if err != nil {
		return nil, fmt.Errorf("database: summing edge estimates: %w", err)
	}
	// Rows stored before reasons were kept say unknown until a rebuild.
	xw := edgeWhere(f)
	xw.add("x.excluded")
	if x.Exclusions, err = e.named(ctx, `SELECT COALESCE(x.exclusion, 'unknown'), sum(x.requests)::bigint FROM tide.edge_traffic x WHERE `+
		xw.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1`, xw.args...); err != nil {
		return nil, err
	}
	w.add("NOT x.excluded")
	if err := e.edgeBreakdowns(ctx, w, &x); err != nil {
		return nil, err
	}
	if x.Trend, err = e.edgeBuckets(ctx, f, w); err != nil {
		return nil, err
	}
	return &x, nil
}

// edgeBreakdowns reads the top values of every edge dimension in one pass over the range.
func (e *Engine) edgeBreakdowns(ctx context.Context, w *where, x *Edge) error {
	dims := []struct {
		col   string
		limit int
		dst   *[]NamedCount
		known bool // rows without a value are left out, not counted as unknown
	}{
		{"x.cache_status", 20, &x.CacheStatuses, false},
		{"(x.status / 100)::text || 'xx'", 10, &x.Statuses, false},
		{"x.agent_id", 20, &x.Agents, true},
		{"x.agent_category", 20, &x.Categories, true},
		{"x.host", 20, &x.Hosts, false},
		{"x.project_id", 20, &x.Projects, false},
		{"x.path", 20, &x.Paths, false},
	}
	var cols, sets, keys, vals, limits, unknown []string
	for i, d := range dims {
		*d.dst = []NamedCount{}
		cols = append(cols, fmt.Sprintf("%s AS d%d", d.col, i))
		sets = append(sets, fmt.Sprintf("(d%d)", i))
		keys = append(keys, fmt.Sprintf("WHEN GROUPING(d%d) = 0 THEN %d", i, i))
		vals = append(vals, fmt.Sprintf("WHEN GROUPING(d%d) = 0 THEN d%d", i, i))
		limits = append(limits, fmt.Sprintf("WHEN %d THEN %d", i, d.limit))
		if d.known {
			unknown = append(unknown, fmt.Sprint(i))
		}
	}
	q := fmt.Sprintf(`SELECT k, v, n FROM (
		  SELECT k, v, n, row_number() OVER (PARTITION BY k ORDER BY n DESC, v) AS r FROM (
		    SELECT CASE %s END AS k, CASE %s END AS v, sum(s.requests)::bigint AS n
		    FROM (SELECT x.requests, %s FROM tide.edge_traffic x WHERE %s) s
		    GROUP BY GROUPING SETS (%s)) g
		  WHERE NOT (k IN (%s) AND v IS NULL)) t
		WHERE r <= CASE k %s END ORDER BY k, r`,
		strings.Join(keys, " "), strings.Join(vals, " "), strings.Join(cols, ", "), w.sql(),
		strings.Join(sets, ", "), strings.Join(unknown, ", "), strings.Join(limits, " "))
	rows, err := e.DB.Query(ctx, q, w.args...)
	if err != nil {
		return fmt.Errorf("database: breaking down edge estimates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k int
		var v *string
		var n int64
		if err := rows.Scan(&k, &v, &n); err != nil {
			return fmt.Errorf("database: breaking down edge estimates: %w", err)
		}
		name := "unknown"
		if v != nil && *v != "" {
			name = *v
		}
		*dims[k].dst = append(*dims[k].dst, NamedCount{Name: name, Count: n})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: breaking down edge estimates: %w", err)
	}
	return nil
}

// edgeBuckets is the edge estimates per bucket, null before the first stored hour.
func (e *Engine) edgeBuckets(ctx context.Context, f Filter, w *where) ([]EdgeBucket, error) {
	var first *time.Time
	if err := e.DB.QueryRow(ctx, `SELECT min(hour) FROM tide.edge_traffic`).Scan(&first); err != nil {
		return nil, fmt.Errorf("database: finding the first edge hour: %w", err)
	}
	bucket := f.Bucket
	if bucket == "" {
		bucket = defaultBucket(f)
	}
	n := len(w.args)
	args := append(append([]any{}, w.args...), bucket, "1 "+bucket)
	rows, err := e.DB.Query(ctx, fmt.Sprintf(`WITH b AS (
		  SELECT generate_series(date_trunc($%[1]d, $1::timestamptz), $2::timestamptz - interval '1 microsecond', $%[2]d::interval) AS start),
		c AS (
		  SELECT date_trunc($%[1]d, x.hour) AS start, sum(x.requests) AS req,
		    sum(x.requests) FILTER (WHERE x.ua_class = 'automated') AS auto, sum(x.requests) FILTER (WHERE %[3]s) AS cached
		  FROM tide.edge_traffic x WHERE %[4]s GROUP BY 1)
		SELECT b.start, COALESCE(c.req, 0)::bigint, COALESCE(c.auto, 0)::bigint, COALESCE(c.cached, 0)::bigint
		FROM b LEFT JOIN c ON c.start = b.start ORDER BY b.start`, n+1, n+2, cachedSQL, w.sql()), args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting edge buckets: %w", err)
	}
	type raw struct {
		start             time.Time
		req, auto, cached int64
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (raw, error) {
		var x raw
		return x, r.Scan(&x.start, &x.req, &x.auto, &x.cached)
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting edge buckets: %w", err)
	}
	out := make([]EdgeBucket, 0, len(list))
	for i, x := range list {
		b := EdgeBucket{Start: x.start.UTC()}
		end := f.To
		if i+1 < len(list) {
			end = list[i+1].start
		}
		if first != nil && end.After(*first) {
			b.Requests, b.Automated, b.Cached = &x.req, &x.auto, &x.cached
		}
		out = append(out, b)
	}
	return out, nil
}
