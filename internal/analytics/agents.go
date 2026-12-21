package analytics

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
)

// automatedSQL is a canonical request from a client that declared automation.
const automatedSQL = httpCanonical + " AND e.ua_class = 'automated'"

// Agents is automated traffic as services observed it, by category, operator and agent, with
// Cloudflare's separate edge estimate.
type Agents struct {
	Requests     int64              `json:"requests"`
	AIRequests   int64              `json:"ai_requests"`
	Verification VerificationCounts `json:"verification"`
	Categories   []CategoryStats    `json:"categories"`
	Operators    []NamedCount       `json:"operators"`
	Agents       []AgentStats       `json:"agents"`
	Unidentified []NamedCount       `json:"unidentified"`
	Statuses     []NamedCount       `json:"status_classes"`
	Projects     []NamedCount       `json:"projects"`
	Paths        []RouteStats       `json:"top_paths"`
	Bytes        Bytes              `json:"response_bytes"`
	Trend        []AgentBucket      `json:"trend"`
	Edge         *Edge              `json:"edge"`
}

// VerificationCounts split automated requests by what their address said about the declared agent.
type VerificationCounts struct {
	Verified     int64 `json:"verified"`
	Failed       int64 `json:"failed"`
	Unverified   int64 `json:"unverified"`
	Unidentified int64 `json:"unidentified"`
}

// CategoryStats is one agent category.
type CategoryStats struct {
	Category string `json:"category"`
	AI       bool   `json:"ai"`
	Requests int64  `json:"requests"`
	Agents   int64  `json:"agents"`
}

// CatalogAgent is a known agent as the catalog describes it.
type CatalogAgent struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Operator   *string `json:"operator"`
	Category   string  `json:"category"`
	Purpose    string  `json:"purpose"`
	AI         bool    `json:"ai"`
	Verifiable bool    `json:"verifiable"`
}

// AgentStats is one agent's requests in the range.
type AgentStats struct {
	Agent      CatalogAgent       `json:"agent"`
	Requests   int64              `json:"requests"`
	PageViews  int64              `json:"html_pages"`
	Errors4xx  int64              `json:"responses_4xx"`
	Errors5xx  int64              `json:"responses_5xx"`
	Bytes      *int64             `json:"response_bytes"`
	Addresses  int64              `json:"visitors"`
	Projects   []string           `json:"projects"`
	FirstSeen  time.Time          `json:"first_seen"`
	LastSeen   time.Time          `json:"last_seen"`
	Verified   VerificationCounts `json:"verification"`
	EdgeRecent *int64             `json:"edge_estimated_requests"`
}

// AgentBucket is automated requests in one bucket, null before Tide's first observation.
type AgentBucket struct {
	Start      time.Time `json:"start"`
	Requests   *int64    `json:"requests"`
	AIRequests *int64    `json:"ai_requests"`
	Failed     *int64    `json:"failed_verification"`
}

// AgentDetail is one agent's activity: what it fetched, where, and how the services answered.
type AgentDetail struct {
	Stats    AgentStats    `json:"stats"`
	Paths    []RouteStats  `json:"top_paths"`
	Statuses []NamedCount  `json:"status_classes"`
	Projects []NamedCount  `json:"projects"`
	Trend    []AgentBucket `json:"trend"`
	Edge     *Edge         `json:"edge"`
	Recent   []Event       `json:"recent"`
}

// CatalogEntry turns a domain agent into its API form.
func CatalogEntry(a *domain.Agent) CatalogAgent {
	return CatalogAgent{ID: a.ID, Name: a.Name, Operator: strp(a.Operator), Category: a.Category, Purpose: a.Purpose,
		AI: domain.IsAI(a.Category), Verifiable: a.Ranges != ""}
}

// Agents is automated traffic in the range.
func (e *Engine) Agents(ctx context.Context, f Filter) (Agents, error) {
	var a Agents
	f.Traffic = "automated"
	w := eventWhere(f, f.From, f.To)
	w.add(httpCanonical)
	base := ` FROM tide.events e WHERE ` + w.sql()
	err := e.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE e.agent_category IN `+aiCategories+`),
		count(*) FILTER (WHERE e.agent_verification = 'verified'), count(*) FILTER (WHERE e.agent_verification = 'failed'),
		count(*) FILTER (WHERE e.agent_verification = 'unverified'), count(*) FILTER (WHERE e.agent_id IS NULL),
		sum(e.origin_bytes), count(e.origin_bytes)`+base, w.args...).Scan(&a.Requests, &a.AIRequests,
		&a.Verification.Verified, &a.Verification.Failed, &a.Verification.Unverified, &a.Verification.Unidentified,
		&a.Bytes.Origin, &a.Bytes.OriginSamples)
	if err != nil {
		return a, fmt.Errorf("database: counting automated requests: %w", err)
	}
	rows, err := e.DB.Query(ctx, `SELECT COALESCE(e.agent_category, 'unknown'), count(*), count(DISTINCT e.agent_id)`+base+` GROUP BY 1 ORDER BY 2 DESC, 1`, w.args...)
	if err != nil {
		return a, fmt.Errorf("database: counting agent categories: %w", err)
	}
	if a.Categories, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CategoryStats, error) {
		var c CategoryStats
		err := r.Scan(&c.Category, &c.Requests, &c.Agents)
		c.AI = domain.IsAI(c.Category)
		return c, err
	}); err != nil {
		return a, fmt.Errorf("database: counting agent categories: %w", err)
	}
	if a.Agents, err = e.agentStats(ctx, w, 100); err != nil {
		return a, err
	}
	ops := map[string]int64{}
	var order []string
	for _, s := range a.Agents {
		op := "unknown"
		if s.Agent.Operator != nil {
			op = *s.Agent.Operator
		}
		if _, ok := ops[op]; !ok {
			order = append(order, op)
		}
		ops[op] += s.Requests
	}
	a.Operators = sortedCounts(ops, order)
	// A browser's request its session made automated has no declared name: it's listed by its category.
	if a.Unidentified, err = e.named(ctx, `SELECT COALESCE(e.agent_token, e.agent_category), count(*)`+base+` AND e.agent_id IS NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, w.args...); err != nil {
		return a, err
	}
	if a.Statuses, err = e.named(ctx, `SELECT CASE WHEN e.status IS NULL THEN 'unknown' ELSE (e.status / 100)::text || 'xx' END, count(*)`+base+` GROUP BY 1 ORDER BY 1`, w.args...); err != nil {
		return a, err
	}
	if a.Projects, err = e.named(ctx, `SELECT e.project_id, count(*)`+base+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, w.args...); err != nil {
		return a, err
	}
	if a.Paths, err = e.paths(ctx, base, w.args); err != nil {
		return a, err
	}
	if a.Trend, err = e.agentBuckets(ctx, f); err != nil {
		return a, err
	}
	if a.Edge, err = e.Edge(ctx, f); err != nil || a.Edge == nil {
		return a, err
	}
	return a, e.edgeByAgent(ctx, f, a.Agents)
}

// edgeByAgent fills in each listed agent's edge estimate for the range.
func (e *Engine) edgeByAgent(ctx context.Context, f Filter, list []AgentStats) error {
	w := edgeWhere(f)
	w.add("NOT x.excluded AND x.agent_id IS NOT NULL")
	rows, err := e.DB.Query(ctx, `SELECT x.agent_id, sum(x.requests)::bigint FROM tide.edge_traffic x WHERE `+w.sql()+` GROUP BY 1`, w.args...)
	if err != nil {
		return fmt.Errorf("database: counting edge requests by agent: %w", err)
	}
	byAgent := map[string]int64{}
	for rows.Next() {
		var id string
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return fmt.Errorf("database: counting edge requests by agent: %w", err)
		}
		byAgent[id] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: counting edge requests by agent: %w", err)
	}
	for i := range list {
		n := byAgent[list[i].Agent.ID]
		list[i].EdgeRecent = &n
	}
	return nil
}

// agentStats is each named agent's counts, most requests first.
func (e *Engine) agentStats(ctx context.Context, w *where, limit int) ([]AgentStats, error) {
	rows, err := e.DB.Query(ctx, `SELECT e.agent_id, count(*),
		count(*) FILTER (WHERE e.is_page_view), count(*) FILTER (WHERE e.status BETWEEN 400 AND 499), count(*) FILTER (WHERE e.status >= 500),
		sum(e.origin_bytes), count(DISTINCT e.visitor_id),
		COALESCE(array_agg(DISTINCT e.project_id) FILTER (WHERE e.project_id IS NOT NULL), '{}'), min(e.occurred_at), max(e.occurred_at),
		count(*) FILTER (WHERE e.agent_verification = 'verified'), count(*) FILTER (WHERE e.agent_verification = 'failed'),
		count(*) FILTER (WHERE e.agent_verification = 'unverified')
		FROM tide.events e WHERE `+w.sql()+` AND e.agent_id IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT `+fmt.Sprint(limit), w.args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting agents: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (AgentStats, error) {
		var s AgentStats
		var id string
		err := r.Scan(&id, &s.Requests, &s.PageViews, &s.Errors4xx, &s.Errors5xx, &s.Bytes, &s.Addresses, &s.Projects,
			&s.FirstSeen, &s.LastSeen, &s.Verified.Verified, &s.Verified.Failed, &s.Verified.Unverified)
		s.FirstSeen, s.LastSeen = s.FirstSeen.UTC(), s.LastSeen.UTC()
		if a := domain.AgentByID(id); a != nil {
			s.Agent = CatalogEntry(a)
		} else {
			s.Agent = CatalogAgent{ID: id, Name: id, Category: domain.CatOtherBot}
		}
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting agents: %w", err)
	}
	if list == nil {
		list = []AgentStats{}
	}
	return list, nil
}

// paths is the most requested paths under a base query.
func (e *Engine) paths(ctx context.Context, base string, args []any) ([]RouteStats, error) {
	rows, err := e.DB.Query(ctx, `SELECT e.project_id, e.host, COALESCE(e.path, ''), mode() WITHIN GROUP (ORDER BY e.route),
		count(*), count(*) FILTER (WHERE e.is_page_view), `+responses4xx+`, `+responses5xx+base+`
		GROUP BY 1, 2, 3 ORDER BY 5 DESC, 3 LIMIT 20`, args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting paths: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (RouteStats, error) {
		var x RouteStats
		return x, r.Scan(&x.Project, &x.Host, &x.Path, &x.Route, &x.Requests, &x.PageViews, &x.Responses4xx, &x.Responses5xx)
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting paths: %w", err)
	}
	if list == nil {
		list = []RouteStats{}
	}
	return list, nil
}

// agentBuckets is automated requests per bucket.
func (e *Engine) agentBuckets(ctx context.Context, f Filter) ([]AgentBucket, error) {
	first, err := e.firstObservation(ctx)
	if err != nil {
		return nil, err
	}
	if f.Bucket == "" {
		f.Bucket = defaultBucket(f)
	}
	w := eventWhere(f, f.From, f.To)
	w.add(automatedSQL)
	n := len(w.args)
	rows, err := e.DB.Query(ctx, fmt.Sprintf(`WITH b AS (
		  SELECT generate_series(date_trunc($%[1]d, $1::timestamptz), $2::timestamptz - interval '1 microsecond', $%[2]d::interval) AS start),
		c AS (
		  SELECT date_trunc($%[1]d, e.occurred_at) AS start, count(*) AS req,
		    count(*) FILTER (WHERE e.agent_category IN %[3]s) AS ai, count(*) FILTER (WHERE e.agent_verification = 'failed') AS failed
		  FROM tide.events e WHERE %[4]s GROUP BY 1)
		SELECT b.start, COALESCE(c.req, 0), COALESCE(c.ai, 0), COALESCE(c.failed, 0)
		FROM b LEFT JOIN c ON c.start = b.start ORDER BY b.start`, n+1, n+2, aiCategories, w.sql()), append(w.args, f.Bucket, "1 "+f.Bucket)...)
	if err != nil {
		return nil, fmt.Errorf("database: counting automated buckets: %w", err)
	}
	type raw struct {
		start           time.Time
		req, ai, failed int64
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (raw, error) {
		var x raw
		return x, r.Scan(&x.start, &x.req, &x.ai, &x.failed)
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting automated buckets: %w", err)
	}
	out := make([]AgentBucket, 0, len(list))
	for i, x := range list {
		b := AgentBucket{Start: x.start.UTC()}
		end := f.To
		if i+1 < len(list) {
			end = list[i+1].start
		}
		if first != nil && end.After(*first) {
			b.Requests, b.AIRequests, b.Failed = &x.req, &x.ai, &x.failed
		}
		out = append(out, b)
	}
	return out, nil
}

// Agent is one cataloged agent's activity in the range; an agent never seen has zero counts.
func (e *Engine) Agent(ctx context.Context, f Filter, id string) (AgentDetail, error) {
	a := domain.AgentByID(id)
	if a == nil {
		return AgentDetail{}, ErrNotFound
	}
	var d AgentDetail
	f.Traffic, f.Agent = "automated", id
	w := eventWhere(f, f.From, f.To)
	w.add(httpCanonical)
	base := ` FROM tide.events e WHERE ` + w.sql()
	list, err := e.agentStats(ctx, w, 1)
	if err != nil {
		return d, err
	}
	d.Stats = AgentStats{Agent: CatalogEntry(a), Projects: []string{}}
	if len(list) == 1 {
		d.Stats = list[0]
	}
	if d.Paths, err = e.paths(ctx, base, w.args); err != nil {
		return d, err
	}
	if d.Statuses, err = e.named(ctx, `SELECT CASE WHEN e.status IS NULL THEN 'unknown' ELSE (e.status / 100)::text || 'xx' END, count(*)`+base+` GROUP BY 1 ORDER BY 1`, w.args...); err != nil {
		return d, err
	}
	if d.Projects, err = e.named(ctx, `SELECT e.project_id, count(*)`+base+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, w.args...); err != nil {
		return d, err
	}
	if d.Trend, err = e.agentBuckets(ctx, f); err != nil {
		return d, err
	}
	if d.Edge, err = e.Edge(ctx, f); err != nil {
		return d, err
	}
	if d.Edge != nil {
		d.Stats.EdgeRecent = &d.Edge.Requests
	}
	rows, err := e.DB.Query(ctx, `SELECT `+eventColumns+base+` ORDER BY e.occurred_at DESC, e.id DESC LIMIT 20`, w.args...)
	if err != nil {
		return d, fmt.Errorf("database: listing an agent's requests: %w", err)
	}
	recent, err := pgx.CollectRows(rows, scanEvent)
	if err != nil {
		return d, fmt.Errorf("database: listing an agent's requests: %w", err)
	}
	d.Recent = make([]Event, len(recent))
	for i, r := range recent {
		d.Recent[i] = r.Event
	}
	return d, e.attachRefs(ctx, d.Recent)
}

// Catalog is what Tide recognizes: agents, AI referrers, categories, and the address lists.
type Catalog struct {
	Agents     []CatalogAgent    `json:"agents"`
	AIServices []AIServiceEntry  `json:"ai_services"`
	Categories []CategoryEntry   `json:"categories"`
	Lists      []VerificationSet `json:"verification_lists"`
	Notes      []string          `json:"notes"`
}

// AIServiceEntry is an AI product recognized as a referrer.
type AIServiceEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Operator string   `json:"operator"`
	Hosts    []string `json:"hosts"`
}

// CategoryEntry is an agent category.
type CategoryEntry struct {
	ID          string `json:"id"`
	AI          bool   `json:"ai"`
	Description string `json:"description"`
}

// VerificationSet is an operator's address list and its state here.
type VerificationSet struct {
	ID            string     `json:"id"`
	Operator      string     `json:"operator"`
	URL           string     `json:"url"`
	Agents        []string   `json:"agents"`
	Prefixes      int64      `json:"prefixes"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	LastError     *string    `json:"last_error"`
}

// Catalog lists what Tide recognizes and the state of each verification list.
func (e *Engine) Catalog(ctx context.Context, verify bool) (Catalog, error) {
	c := Catalog{Agents: []CatalogAgent{}, AIServices: []AIServiceEntry{}, Categories: []CategoryEntry{}, Lists: []VerificationSet{}, Notes: []string{
		"agents are recognized by the name their User-Agent declares; anyone can copy it, so verification checks the address against the operator's published list",
		"an agent without a published list can't be verified: its requests stay unverified",
	}}
	if !verify {
		c.Notes = append(c.Notes, "verification is off (agents.verify): every agent stays unverified")
	}
	for i := range domain.Catalog {
		c.Agents = append(c.Agents, CatalogEntry(&domain.Catalog[i]))
	}
	for _, s := range domain.AIServices {
		c.AIServices = append(c.AIServices, AIServiceEntry{ID: s.ID, Name: s.Name, Operator: s.Operator, Hosts: s.Hosts})
	}
	for _, x := range domain.Categories {
		c.Categories = append(c.Categories, CategoryEntry{ID: x.ID, AI: domain.IsAI(x.ID), Description: x.Description})
	}
	type state struct {
		last *time.Time
		err  string
		n    int64
	}
	states := map[string]state{}
	rows, err := e.DB.Query(ctx, `SELECT s.partition, s.last_success_at, s.last_error,
		(SELECT count(*) FROM tide.agent_ranges r WHERE r.list_id = s.partition)
		FROM tide.source_state s WHERE s.source = 'verification'`)
	if err != nil {
		return c, fmt.Errorf("database: reading address lists: %w", err)
	}
	for rows.Next() {
		var id string
		var s state
		if err := rows.Scan(&id, &s.last, &s.err, &s.n); err != nil {
			rows.Close()
			return c, err
		}
		states[id] = s
	}
	rows.Close()
	if err := rows.Err(); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, err
	}
	for _, l := range domain.RangeLists {
		s := states[l.ID]
		v := VerificationSet{ID: l.ID, Operator: l.Operator, URL: l.URL, Agents: domain.AgentsVerifiedBy(l.ID), Prefixes: s.n,
			LastSuccessAt: utc(s.last), LastError: strp(s.err)}
		c.Lists = append(c.Lists, v)
	}
	return c, nil
}

// aiReferrals counts browser-like sessions by the AI product their entry referrer belongs to.
func (e *Engine) aiReferrals(ctx context.Context, f Filter) ([]AIReferral, error) {
	sw := sessionWhere(f, f.From, f.To)
	sw.add(engagedSession + " AND s.referrer_service IS NOT NULL")
	rows, err := e.DB.Query(ctx, `SELECT s.referrer_service, count(*) FROM tide.sessions s WHERE `+sw.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1`, sw.args...)
	if err != nil {
		return nil, fmt.Errorf("database: counting AI referrals: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (AIReferral, error) {
		var a AIReferral
		err := r.Scan(&a.Service, &a.Sessions)
		a.Name = a.Service
		if s := domain.AIServiceByID(a.Service); s != nil {
			a.Name, a.Operator = s.Name, s.Operator
		}
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("database: counting AI referrals: %w", err)
	}
	if list == nil {
		list = []AIReferral{}
	}
	return list, nil
}

// sortedCounts orders counts by value, then by first appearance.
func sortedCounts(m map[string]int64, order []string) []NamedCount {
	out := make([]NamedCount, 0, len(order))
	for _, k := range order {
		out = append(out, NamedCount{Name: k, Count: m[k]})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].Count > out[j-1].Count || out[j].Count == out[j-1].Count && out[j].Name < out[j-1].Name); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
