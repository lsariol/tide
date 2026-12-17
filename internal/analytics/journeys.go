package analytics

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
)

// VisitorDetail is a visitor with its observed addresses and recent sessions; callers audit the read.
func (e *Engine) VisitorDetail(ctx context.Context, id string) (VisitorDetail, error) {
	var d VisitorDetail
	v := &d.Visitor
	err := e.DB.QueryRow(ctx, `SELECT v.id, v.epoch, v.first_seen, v.last_seen, v.events, v.page_views, v.sessions,
		COALESCE((SELECT array_agg(DISTINCT project_id) FROM tide.events WHERE visitor_id = v.id AND project_id IS NOT NULL), '{}'),
		COALESCE((SELECT array_agg(DISTINCT ua_class) FROM tide.events WHERE visitor_id = v.id AND ua_class IS NOT NULL), '{}'),
		COALESCE((SELECT array_agg(DISTINCT agent_id) FROM tide.events WHERE visitor_id = v.id AND agent_id IS NOT NULL), '{}'),
		v.ua_class, v.ua_browser, v.ua_os, v.country FROM tide.visitors v WHERE v.id = $1`, id).Scan(
		&v.ID, &v.Window, &v.FirstSeen, &v.LastSeen, &v.Events, &v.PageViews, &v.Sessions, &v.Projects,
		&v.Classes, &v.Agents, &v.Client.Class, &v.Client.Browser, &v.Client.OS, &v.Client.Country)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	if err != nil {
		return d, fmt.Errorf("database: reading a visitor: %w", err)
	}
	v.Label = domain.VisitorLabel(v.ID)
	_, v.WindowEnd = domain.EpochBounds(v.Window)
	v.FirstSeen, v.LastSeen = v.FirstSeen.UTC(), v.LastSeen.UTC()
	rows, err := e.DB.Query(ctx, `SELECT host(ip), first_seen, last_seen FROM tide.visitor_ips WHERE visitor_id = $1 ORDER BY first_seen`, id)
	if err != nil {
		return d, fmt.Errorf("database: reading a visitor's addresses: %w", err)
	}
	d.Addresses, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Address, error) {
		var a Address
		err := r.Scan(&a.IP, &a.FirstSeen, &a.LastSeen)
		a.FirstSeen, a.LastSeen = a.FirstSeen.UTC(), a.LastSeen.UTC()
		return a, err
	})
	if err != nil {
		return d, fmt.Errorf("database: reading a visitor's addresses: %w", err)
	}
	sw := &where{}
	sw.add("s.visitor_id = ?", id)
	if d.Sessions, err = e.sessions(ctx, sw, "", 50); err != nil {
		return d, err
	}
	d.Note = "A visitor is one client address within one 90-day window: not a verified person. Shared addresses, VPNs and NAT join people; changing addresses split them. An automated client on the address gets sessions of its own."
	return d, nil
}

const sessionColumns = `s.id, s.visitor_id, s.started_at, s.ended_at, s.events, s.page_views, s.is_returning,
	s.entry_project, s.entry_host, s.entry_path, s.exit_project, s.exit_host, s.exit_path, s.referrer, s.referrer_service, s.projects,
	s.traffic_class, s.agent_id`

func scanSession(r pgx.CollectableRow) (SessionSummary, error) {
	var s SessionSummary
	err := r.Scan(&s.ID, &s.VisitorID, &s.Start, &s.End, &s.Events, &s.PageViews, &s.Returning,
		&s.Entry.Project, &s.Entry.Host, &s.Entry.Path, &s.Exit.Project, &s.Exit.Host, &s.Exit.Path, &s.Referrer, &s.AIService, &s.Projects,
		&s.Class, &s.Agent)
	s.Start, s.End = s.Start.UTC(), s.End.UTC()
	s.DurationS = int64(s.End.Sub(s.Start).Seconds())
	s.VisitorLabel = domain.VisitorLabel(s.VisitorID)
	return s, err
}

func (e *Engine) sessions(ctx context.Context, w *where, extra string, limit int) ([]SessionSummary, error) {
	rows, err := e.DB.Query(ctx, `SELECT `+sessionColumns+` FROM tide.sessions s WHERE `+w.sql()+extra+
		` ORDER BY s.started_at DESC, s.id DESC LIMIT `+fmt.Sprint(limit), w.args...)
	if err != nil {
		return nil, fmt.Errorf("database: listing sessions: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanSession)
	if err != nil {
		return nil, fmt.Errorf("database: listing sessions: %w", err)
	}
	if list == nil {
		list = []SessionSummary{}
	}
	return list, nil
}

// SessionList is sessions that started in the range, newest first.
func (e *Engine) SessionList(ctx context.Context, f Filter) (List[SessionSummary], error) {
	c, err := decodeCursor(f.Cursor, "sessions")
	if err != nil {
		return List[SessionSummary]{}, err
	}
	w := sessionWhere(f, f.From, f.To)
	if c != nil {
		w.add("(s.started_at, s.id) < (?, ?)", c.T, c.ID)
	}
	list, err := e.sessions(ctx, w, "", f.Limit+1)
	if err != nil {
		return List[SessionSummary]{}, err
	}
	out := List[SessionSummary]{Items: list}
	if len(list) > f.Limit {
		out.Items = list[:f.Limit]
		last := out.Items[f.Limit-1]
		out.NextCursor = encodeCursor(last.Start, last.ID, "sessions")
	}
	return out, nil
}

// SessionDetail is a session's ordered timeline, with referrer evidence and transitions.
func (e *Engine) SessionDetail(ctx context.Context, id string) (SessionDetail, error) {
	var d SessionDetail
	rows, err := e.DB.Query(ctx, `SELECT `+sessionColumns+` FROM tide.sessions s WHERE s.id = $1`, id)
	if err != nil {
		return d, fmt.Errorf("database: reading a session: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanSession)
	if err != nil {
		return d, fmt.Errorf("database: reading a session: %w", err)
	}
	if len(list) == 0 {
		return d, ErrNotFound
	}
	d.Session = list[0]
	rows, err = e.DB.Query(ctx, `SELECT `+eventColumns+` FROM tide.events e WHERE e.session_id = $1 ORDER BY e.occurred_at, e.seq LIMIT 1000`, id)
	if err != nil {
		return d, fmt.Errorf("database: reading a session's events: %w", err)
	}
	evs, err := pgx.CollectRows(rows, scanEvent)
	if err != nil {
		return d, fmt.Errorf("database: reading a session's events: %w", err)
	}
	d.Timeline, d.Transitions = []Event{}, []Step{}
	// Evidence and transitions compare page views with the page view before them.
	var prev *eventRow
	for i := range evs {
		ev := &evs[i]
		if ev.PageView {
			ev.Evidence = evidence(prev, ev)
			if prev != nil && (deref(prev.Host) != deref(ev.Host) || deref(prev.Path) != deref(ev.Path)) {
				d.Transitions = append(d.Transitions, Step{
					From:     Page{Project: prev.Project, Host: prev.Host, Path: prev.Path},
					To:       Page{Project: ev.Project, Host: ev.Host, Path: ev.Path},
					Evidence: *ev.Evidence,
				})
			}
			prev = ev
		}
		d.Timeline = append(d.Timeline, ev.Event)
	}
	return d, e.attachRefs(ctx, d.Timeline)
}

// evidence says whether a referrer shows where the visitor came from, or only the order of events does.
func evidence(prev, ev *eventRow) *string {
	s := "none"
	switch {
	case prev == nil && ev.refHost != nil:
		s = "observed_referrer"
	case prev == nil:
		s = "none"
	case ev.refHost != nil && deref(ev.refHost) == deref(prev.Host):
		s = "observed_referrer"
	default:
		s = "inferred_chronology"
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Events is a page of safe normalized events.
func (e *Engine) Events(ctx context.Context, f Filter) (List[Event], error) {
	c, err := decodeCursor(f.Cursor, "events:"+f.Order)
	if err != nil {
		return List[Event]{}, err
	}
	w := eventWhere(f, f.From, f.To)
	dir, cmp := "DESC", "<"
	if f.Order == "asc" {
		dir, cmp = "ASC", ">"
	}
	if c != nil {
		w.add("(e.occurred_at, e.id) "+cmp+" (?, ?)", c.T, c.ID)
	}
	rows, err := e.DB.Query(ctx, `SELECT `+eventColumns+` FROM tide.events e WHERE `+w.sql()+
		` ORDER BY e.occurred_at `+dir+`, e.id `+dir+` LIMIT `+fmt.Sprint(f.Limit+1), w.args...)
	if err != nil {
		return List[Event]{}, fmt.Errorf("database: listing events: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanEvent)
	if err != nil {
		return List[Event]{}, fmt.Errorf("database: listing events: %w", err)
	}
	out := List[Event]{Items: []Event{}}
	for i, x := range list {
		if i == f.Limit {
			last := list[i-1]
			out.NextCursor = encodeCursor(last.Time, last.ID, "events:"+f.Order)
			break
		}
		out.Items = append(out.Items, x.Event)
	}
	return out, e.attachRefs(ctx, out.Items)
}

// Referrals are referrers, landing pages and sessions without a referrer, for browser-like traffic.
func (e *Engine) Referrals(ctx context.Context, f Filter) (Referrals, error) {
	var r Referrals
	var err error
	if r.AI, err = e.aiReferrals(ctx, f); err != nil {
		return r, err
	}
	if r.External, err = e.externalReferrers(ctx, f, 50); err != nil {
		return r, err
	}
	w := eventWhere(f, f.From, f.To)
	w.add(pageView + " AND e.referrer_host IS NOT NULL AND (e.referrer_host = e.host OR e.referrer_host IN " + knownHosts + ")")
	if r.Internal, err = e.named(ctx, `SELECT e.referrer_host, count(*) FROM tide.events e WHERE `+w.sql()+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, w.args...); err != nil {
		return r, err
	}
	sw := sessionWhere(f, f.From, f.To)
	sw.add("s.traffic_class = 'browser'")
	if err := e.DB.QueryRow(ctx, `SELECT count(*) FROM tide.sessions s WHERE `+sw.sql()+` AND s.referrer IS NULL`, sw.args...).Scan(&r.DirectUnknown); err != nil {
		return r, fmt.Errorf("database: counting direct sessions: %w", err)
	}
	rows, err := e.DB.Query(ctx, `SELECT s.entry_project, s.entry_host, s.entry_path, count(*) FROM tide.sessions s WHERE `+sw.sql()+`
		GROUP BY 1, 2, 3 ORDER BY 4 DESC, 3 LIMIT 50`, sw.args...)
	if err != nil {
		return r, fmt.Errorf("database: counting landing pages: %w", err)
	}
	r.Landing, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (LandingStats, error) {
		var l LandingStats
		return l, row.Scan(&l.Page.Project, &l.Page.Host, &l.Page.Path, &l.Sessions)
	})
	if r.Landing == nil {
		r.Landing = []LandingStats{}
	}
	return r, err
}

// Transitions are directed moves between projects or hosts within browser-like sessions, and shared visitors.
func (e *Engine) Transitions(ctx context.Context, f Filter) (Transitions, error) {
	var t Transitions
	w := eventWhere(f, f.From, f.To)
	w.add("e.session_id IS NOT NULL AND " + pageView)
	rows, err := e.DB.Query(ctx, `WITH pv AS (
		  SELECT e.project_id, e.host, e.path, e.referrer_host, e.referrer_path,
		         lag(e.project_id) OVER w AS p_project, lag(e.host) OVER w AS p_host, lag(e.path) OVER w AS p_path,
		         row_number() OVER w AS n
		  FROM tide.events e WHERE `+w.sql()+`
		  WINDOW w AS (PARTITION BY e.session_id ORDER BY e.occurred_at, e.seq))
		SELECT p_project, p_host, project_id, host, count(*),
		       count(*) FILTER (WHERE referrer_host = p_host)
		FROM pv WHERE n > 1 AND (p_host IS DISTINCT FROM host OR p_project IS DISTINCT FROM project_id)
		GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC, 1, 2, 3, 4 LIMIT 50`, w.args...)
	if err != nil {
		return t, fmt.Errorf("database: counting transitions: %w", err)
	}
	t.Flows, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Flow, error) {
		var x Flow
		err := r.Scan(&x.FromProject, &x.FromHost, &x.ToProject, &x.ToHost, &x.Total, &x.Observed)
		x.Inferred = x.Total - x.Observed
		return x, err
	})
	if err != nil {
		return t, fmt.Errorf("database: counting transitions: %w", err)
	}
	if t.Flows == nil {
		t.Flows = []Flow{}
	}
	ow := eventWhere(Filter{}, f.From, f.To)
	ow.add("e.visitor_id IS NOT NULL AND e.project_id IS NOT NULL AND e.meaningful AND e.excluded IS NULL AND " + browserOnly)
	rows, err = e.DB.Query(ctx, `WITH vp AS (SELECT DISTINCT e.visitor_id, e.project_id FROM tide.events e WHERE `+ow.sql()+`)
		SELECT a.project_id, b.project_id, count(*) FROM vp a JOIN vp b ON a.visitor_id = b.visitor_id AND a.project_id < b.project_id
		GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 50`, ow.args...)
	if err != nil {
		return t, fmt.Errorf("database: counting overlap: %w", err)
	}
	t.Overlap, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Overlap, error) {
		var x Overlap
		return x, r.Scan(&x.A, &x.B, &x.Visitors)
	})
	if t.Overlap == nil {
		t.Overlap = []Overlap{}
	}
	if f.Project != "" {
		kept := t.Overlap[:0]
		for _, o := range t.Overlap {
			if o.A == f.Project || o.B == f.Project {
				kept = append(kept, o)
			}
		}
		t.Overlap = kept
	}
	return t, err
}

// Security is Access decisions and sampled security actions.
func (e *Engine) Security(ctx context.Context, f Filter) (Security, error) {
	var s Security
	w := eventWhere(f, f.From, f.To)
	w.add("e.kind = 'auth'")
	rows, err := e.DB.Query(ctx, `SELECT e.auth_app, e.host, count(*) FILTER (WHERE e.auth_allowed), count(*) FILTER (WHERE NOT e.auth_allowed)
		FROM tide.events e WHERE `+w.sql()+` GROUP BY 1, 2 ORDER BY 4 DESC, 3 DESC, 2 LIMIT 50`, w.args...)
	if err != nil {
		return s, fmt.Errorf("database: counting auth decisions: %w", err)
	}
	if s.Auth, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuthStats, error) {
		var a AuthStats
		return a, r.Scan(&a.App, &a.Host, &a.Allowed, &a.Denied)
	}); err != nil {
		return s, fmt.Errorf("database: counting auth decisions: %w", err)
	}
	sw := eventWhere(f, f.From, f.To)
	sw.add("e.kind = 'security'")
	rows, err = e.DB.Query(ctx, `SELECT e.security_action, e.security_source, count(*), sum(COALESCE(e.sample_interval, 1))
		FROM tide.events e WHERE `+sw.sql()+` GROUP BY 1, 2 ORDER BY 3 DESC, 1 LIMIT 50`, sw.args...)
	if err != nil {
		return s, fmt.Errorf("database: counting security actions: %w", err)
	}
	if s.Actions, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecurityStats, error) {
		var a SecurityStats
		return a, r.Scan(&a.Action, &a.Source, &a.Sampled, &a.Estimate)
	}); err != nil {
		return s, fmt.Errorf("database: counting security actions: %w", err)
	}
	both := eventWhere(f, f.From, f.To)
	both.add("e.kind IN ('auth', 'security')")
	if err := e.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE e.visitor_id IS NOT NULL), count(*) FILTER (WHERE e.visitor_id IS NULL)
		FROM tide.events e WHERE `+both.sql(), both.args...).Scan(&s.Associated, &s.Without); err != nil {
		return s, fmt.Errorf("database: counting security associations: %w", err)
	}
	rows, err = e.DB.Query(ctx, `SELECT `+eventColumns+` FROM tide.events e WHERE `+both.sql()+` ORDER BY e.occurred_at DESC, e.id DESC LIMIT 20`, both.args...)
	if err != nil {
		return s, fmt.Errorf("database: listing security events: %w", err)
	}
	recent, err := pgx.CollectRows(rows, scanEvent)
	if err != nil {
		return s, fmt.Errorf("database: listing security events: %w", err)
	}
	s.Recent = make([]Event, len(recent))
	for i, r := range recent {
		s.Recent[i] = r.Event
	}
	if s.Auth == nil {
		s.Auth = []AuthStats{}
	}
	if s.Actions == nil {
		s.Actions = []SecurityStats{}
	}
	return s, e.attachRefs(ctx, s.Recent)
}
