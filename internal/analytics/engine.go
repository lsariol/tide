package analytics

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lsariol/tide/internal/domain"
)

// Querier is the read pool, or a transaction in tests.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// SourceInfo is a source partition this deployment reads, or would read once enabled.
type SourceInfo struct {
	Source       string
	Partition    string
	Capability   string // observed, full_within_scope, sampled, aggregate or disabled
	PollInterval time.Duration
	Note         string
}

// Engine answers the analytical endpoints.
type Engine struct {
	DB      Querier
	Now     func() time.Time
	Sources []SourceInfo
}

// ErrNotFound is a missing project, visitor, session or event.
var ErrNotFound = errors.New("not found")

// ErrBadCursor is a cursor this API didn't give out for this query.
var ErrBadCursor = errors.New("invalid cursor")

// Filter is the common query parameters, already validated.
type Filter struct {
	From, To time.Time
	Project  string
	Service  string
	Host     string
	Source   string
	Event    string
	Action   string
	Kind     string
	Visitor  string
	Session  string
	Limit    int
	Cursor   string
	Order    string // asc or desc
	Bucket   string // hour, day or month
}

// where builds a parameterized condition list.
type where struct {
	conds []string
	args  []any
}

// add appends a condition; each ? becomes the next parameter.
func (w *where) add(cond string, vals ...any) {
	for _, v := range vals {
		w.args = append(w.args, v)
		cond = strings.Replace(cond, "?", fmt.Sprintf("$%d", len(w.args)), 1)
	}
	w.conds = append(w.conds, cond)
}

func (w *where) sql() string {
	if len(w.conds) == 0 {
		return "TRUE"
	}
	return strings.Join(w.conds, " AND ")
}

// eventWhere filters events (alias e) by the range and the common filters.
func eventWhere(f Filter, from, to time.Time) *where {
	w := &where{}
	w.add("e.occurred_at >= ?", from)
	w.add("e.occurred_at < ?", to)
	if f.Project != "" {
		w.add("e.project_id = ?", f.Project)
	}
	if f.Service != "" {
		w.add("e.service = ?", f.Service)
	}
	if f.Host != "" {
		w.add("e.host = ?", f.Host)
	}
	if f.Source != "" {
		w.add("? = ANY(e.sources)", f.Source)
	}
	if f.Event != "" {
		w.add("e.event_name = ?", f.Event)
	}
	if f.Action != "" {
		w.add("e.action = ?", f.Action)
	}
	if f.Kind != "" {
		w.add("e.kind = ?", f.Kind)
	}
	if f.Visitor != "" {
		w.add("e.visitor_id = ?", f.Visitor)
	}
	if f.Session != "" {
		w.add("e.session_id = ?", f.Session)
	}
	return w
}

// sessionWhere filters sessions (alias s) that started in the range.
func sessionWhere(f Filter, from, to time.Time) *where {
	w := &where{}
	w.add("s.started_at >= ?", from)
	w.add("s.started_at < ?", to)
	if f.Project != "" {
		w.add("? = ANY(s.projects)", f.Project)
	}
	if f.Visitor != "" {
		w.add("s.visitor_id = ?", f.Visitor)
	}
	return w
}

// cursor is a keyset position: a time and an id.
type cursor struct {
	T  time.Time `json:"t"`
	ID string    `json:"i"`
	Q  string    `json:"q"` // which list it belongs to
}

func encodeCursor(t time.Time, id, q string) *string {
	b, _ := json.Marshal(cursor{T: t.UTC(), ID: id, Q: q})
	s := "c1." + base64.RawURLEncoding.EncodeToString(b)
	return &s
}

func decodeCursor(s, q string) (*cursor, error) {
	if s == "" {
		return nil, nil
	}
	raw, ok := strings.CutPrefix(s, "c1.")
	if !ok {
		return nil, ErrBadCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, ErrBadCursor
	}
	var c cursor
	if err := json.Unmarshal(b, &c); err != nil || c.Q != q || c.ID == "" {
		return nil, ErrBadCursor
	}
	return &c, nil
}

// firstObservation is when Tide's data starts; buckets before it are unknown, not zero.
func (e *Engine) firstObservation(ctx context.Context) (*time.Time, error) {
	var t *time.Time
	err := e.DB.QueryRow(ctx, `SELECT min(observed_at) FROM tide.observations`).Scan(&t)
	return t, err
}

// Coverage describes the sources behind an answer and the gaps in its range.
func (e *Engine) Coverage(ctx context.Context, from, to time.Time, kinds ...string) (Coverage, error) {
	c := Coverage{Sources: []SourceCoverage{}, Gaps: []GapInfo{}, Notes: []string{}}
	now := e.Now()
	rows, err := e.DB.Query(ctx, `SELECT source, partition, last_success_at, newest_event_at, consecutive_failures, last_error
		FROM tide.source_state`)
	if err != nil {
		return c, fmt.Errorf("database: reading source state: %w", err)
	}
	type st struct {
		last, newest *time.Time
		failures     int
		lastErr      string
	}
	states := map[string]st{}
	for rows.Next() {
		var s, p string
		var x st
		if err := rows.Scan(&s, &p, &x.last, &x.newest, &x.failures, &x.lastErr); err != nil {
			rows.Close()
			return c, err
		}
		states[s+"/"+p] = x
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return c, err
	}
	relevant := func(src string) bool {
		if len(kinds) == 0 {
			return true
		}
		for _, k := range kinds {
			if strings.HasPrefix(src, k) {
				return true
			}
		}
		return false
	}
	active, stale, degraded, ever, never, sampledOnly := 0, 0, 0, 0, 0, true
	for _, si := range e.Sources {
		if !relevant(si.Source) {
			continue
		}
		sc := SourceCoverage{Source: si.Source, Partition: si.Partition, Capability: si.Capability, State: "unknown", Note: si.Note}
		if si.Capability == "disabled" {
			sc.State = "disabled"
			c.Sources = append(c.Sources, sc)
			continue
		}
		active++
		if si.Capability != "sampled" {
			sampledOnly = false
		}
		x, ok := states[si.Source+"/"+si.Partition]
		if ok {
			sc.LastSuccessAt, sc.NewestEventAt = utc(x.last), utc(x.newest)
		}
		switch {
		case !ok || x.last == nil:
			sc.State = "unknown"
			never++
		case now.Sub(*x.last) > max(3*si.PollInterval, 5*time.Minute) && x.last.Before(to):
			sc.State, sc.Note = "stale", joinNote(sc.Note, "no successful read since "+x.last.UTC().Format(time.RFC3339))
			stale++
			ever++
		case x.failures > 0:
			sc.State = "degraded"
			degraded++
			ever++
		default:
			sc.State = "ok"
			ever++
		}
		c.Sources = append(c.Sources, sc)
	}
	grows, err := e.DB.Query(ctx, `SELECT source, kind, container, from_ts, to_ts, detail FROM tide.gaps
		WHERE (to_ts IS NULL OR to_ts >= $1) AND (from_ts IS NULL OR from_ts < $2) AND (from_ts IS NOT NULL OR to_ts IS NOT NULL OR noted_at >= $1)
		ORDER BY COALESCE(from_ts, to_ts, noted_at) DESC LIMIT 50`, from, to)
	if err != nil {
		return c, fmt.Errorf("database: reading gaps: %w", err)
	}
	for grows.Next() {
		var g GapInfo
		if err := grows.Scan(&g.Source, &g.Kind, &g.Container, &g.From, &g.To, &g.Detail); err != nil {
			grows.Close()
			return c, err
		}
		if !relevant(g.Source) {
			continue
		}
		g.From, g.To = utc(g.From), utc(g.To)
		c.Gaps = append(c.Gaps, g)
	}
	grows.Close()
	if err := grows.Err(); err != nil {
		return c, err
	}
	first, err := e.firstObservation(ctx)
	if err != nil {
		return c, err
	}
	if first != nil && from.Before(*first) {
		c.Notes = append(c.Notes, "the range starts before Tide's first observation, "+first.UTC().Format(time.RFC3339)+": earlier time is unknown, not zero")
	}
	switch {
	case active == 0:
		c.State = "disabled"
	case ever == 0:
		c.State = "unknown"
	case stale > 0:
		c.State = "stale"
	// A source that has never answered may hold data for the range, so the rest is only part of it.
	case len(c.Gaps) > 0 || degraded > 0 || never > 0 || (first != nil && from.Before(*first)) || first == nil:
		c.State = "partial"
	case sampledOnly:
		c.State = "sampled"
	default:
		c.State = "complete_within_observed_scope"
	}
	return c, nil
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// epochs lists the visitor windows a range touches.
func epochs(from, to time.Time) []int64 {
	var out []int64
	for ep := domain.EpochOf(from); ep <= domain.EpochOf(to.Add(-time.Nanosecond)); ep++ {
		out = append(out, ep)
	}
	return out
}

// Visitors counts distinct visitors of meaningful events per 90-day window; several windows give visitor-windows.
func (e *Engine) Visitors(ctx context.Context, f Filter, from, to time.Time) (VisitorCount, error) {
	w := eventWhere(f, from, to)
	w.add("e.visitor_id IS NOT NULL AND e.meaningful AND e.excluded IS NULL")
	rows, err := e.DB.Query(ctx, `SELECT v.epoch, count(*) FROM (SELECT e.visitor_id FROM tide.events e WHERE `+w.sql()+` GROUP BY 1) x
		JOIN tide.visitors v ON v.id = x.visitor_id GROUP BY v.epoch`, w.args...)
	if err != nil {
		return VisitorCount{}, fmt.Errorf("database: counting visitors: %w", err)
	}
	counts := map[int64]int64{}
	for rows.Next() {
		var ep, n int64
		if err := rows.Scan(&ep, &n); err != nil {
			rows.Close()
			return VisitorCount{}, err
		}
		counts[ep] = n
	}
	rows.Close()
	vc := VisitorCount{Unit: "visitors", Windows: []WindowVisitor{}}
	eps := epochs(from, to)
	if len(eps) > 1 {
		vc.Unit = "visitor_windows"
	}
	for _, ep := range eps {
		start, end := domain.EpochBounds(ep)
		vc.Windows = append(vc.Windows, WindowVisitor{Epoch: ep, Start: start, End: end, Visitors: counts[ep]})
		vc.Value += counts[ep]
	}
	return vc, rows.Err()
}

// eventColumns is the select list Event scans.
const eventColumns = `e.id, e.occurred_at, e.kind, e.event_name, e.action, e.project_id, e.service, e.host, e.method, e.path, e.route,
	e.status, e.origin_status, e.edge_status, e.duration_ms, e.content_type, e.is_page_view, e.page_view_basis, e.meaningful,
	e.background, e.static, e.excluded, e.referrer, e.sampled, e.sample_interval, e.security_action, e.auth_allowed,
	e.merge_state, e.ip_trust, e.ip_conflict, e.visitor_id, e.session_id, e.related_event_id, e.attrs, e.sources,
	e.referrer_host, e.referrer_path`

// eventRow carries an event and the referrer parts used for evidence.
type eventRow struct {
	Event
	refHost, refPath *string
}

func scanEvent(r pgx.CollectableRow) (eventRow, error) {
	var x eventRow
	var trust int16
	var attrs []byte
	err := r.Scan(&x.ID, &x.Time, &x.Kind, &x.Event.Event, &x.Action, &x.Project, &x.Service, &x.Host, &x.Method, &x.Path, &x.Route,
		&x.Status, &x.OriginStatus, &x.EdgeStatus, &x.DurationMS, &x.ContentType, &x.PageView, &x.PageViewBasis, &x.Meaningful,
		&x.Background, &x.Static, &x.Excluded, &x.Referrer, &x.Sampled, &x.SampleRate, &x.SecAction, &x.AuthAllowed,
		&x.Merge, &trust, &x.TrustConflict, &x.VisitorID, &x.SessionID, &x.RelatedID, &attrs, &x.Sources, &x.refHost, &x.refPath)
	if err != nil {
		return x, err
	}
	x.Time = x.Time.UTC()
	x.Trust = domain.Trust(trust).String()
	if x.VisitorID != nil {
		l := domain.VisitorLabel(*x.VisitorID)
		x.VisitorLabel = &l
	}
	if len(attrs) > 0 {
		var m map[string]any
		if json.Unmarshal(attrs, &m) == nil {
			x.Attrs = m
		}
	}
	x.Refs = []Ref{}
	return x, nil
}

// attachRefs adds each event's source references; Blackbox lines older than 30 days are likely gone.
func (e *Engine) attachRefs(ctx context.Context, evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	ids := make([]string, len(evs))
	idx := map[string]int{}
	for i, ev := range evs {
		ids[i] = ev.ID
		idx[ev.ID] = i
	}
	rows, err := e.DB.Query(ctx, `SELECT event_id, source, blackbox_id, blackbox_epoch, observed_at FROM tide.observations WHERE event_id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return fmt.Errorf("database: reading source references: %w", err)
	}
	defer rows.Close()
	cut := e.Now().Add(-30 * 24 * time.Hour)
	for rows.Next() {
		var id, src string
		var r Ref
		var at time.Time
		if err := rows.Scan(&id, &src, &r.BlackboxID, &r.BlackboxEpoch, &at); err != nil {
			return err
		}
		r.Source = src
		if src == domain.SourceBlackbox {
			kept := at.After(cut)
			r.Retained = &kept
		}
		evs[idx[id]].Refs = append(evs[idx[id]].Refs, r)
	}
	return rows.Err()
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
