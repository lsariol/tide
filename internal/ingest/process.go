package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
)

// Processor folds observations into events, visitors and sessions inside the caller's transaction.
type Processor struct {
	Cfg      *config.File
	Rules    domain.Rules
	Sessions domain.SessionRules
	Key      []byte
	ranges   atomic.Pointer[domain.Ranges]
}

// relateWindow is how far apart a security action and the request it acted on may be logged.
const relateWindow = 30 * time.Second

// SetRanges replaces the address lists agents are verified against.
func (p *Processor) SetRanges(r domain.Ranges) { p.ranges.Store(&r) }

// Ranges are the loaded address lists; none until the first load.
func (p *Processor) Ranges() domain.Ranges {
	if r := p.ranges.Load(); r != nil {
		return *r
	}
	return nil
}

// NewProcessor builds a processor from the settings and the visitor key.
func NewProcessor(cfg *config.File, key []byte) *Processor {
	return &Processor{
		Cfg:      cfg,
		Rules:    RulesFrom(cfg),
		Sessions: domain.SessionRules{Inactivity: cfg.Sessions.Inactivity, Extension: cfg.Sessions.Extension},
		Key:      key,
	}
}

// Result counts what one batch did.
type Result struct {
	Accepted     int
	Deduplicated int
	Suppressed   int
	Newest       time.Time
}

// batch is one transaction's working state.
type batch struct {
	tx       pgx.Tx
	affected map[string]time.Time // visitor → earliest changed time
	aliases  map[string]string
	hosts    map[string]string
	services map[[2]string][2]time.Time // project and service → first and last seen in this batch
	// replayed holds the content fingerprints already stored from another Blackbox epoch.
	replayed map[string]bool
	// customRequests are the request IDs of custom events near the batch, which an HTTP event may link.
	customRequests map[string]bool
}

// Apply stores new observations and processes them; duplicates and suppressed ones are counted and skipped.
func (p *Processor) Apply(ctx context.Context, tx pgx.Tx, obs []domain.Observation) (Result, error) {
	var res Result
	if len(obs) == 0 {
		return res, nil
	}
	b := p.newBatch(tx)
	if err := p.prepare(ctx, b, obs); err != nil {
		return res, err
	}
	suppressedIPs, suppressedKeys, err := loadSuppressions(ctx, tx, obs)
	if err != nil {
		return res, err
	}
	for i := range obs {
		o := &obs[i]
		if suppressedKeys[observationKey(o)] || (o.IP.IsValid() && suppressedIPs[domain.SuppressionKey(p.Key, o.IP)]) {
			res.Suppressed++
			continue
		}
		if o.Source == domain.SourceBlackbox && b.replayed[o.ContentFP+"|"+o.BlackboxEpoch] {
			res.Deduplicated++
			continue
		}
		if err := p.resolveProject(ctx, b, o); err != nil {
			return res, err
		}
		eventID := domain.EventID(o.Source, o.Partition, o.ExternalKey)
		inserted, err := insertObservation(ctx, tx, o, eventID)
		if err != nil {
			return res, err
		}
		if !inserted {
			res.Deduplicated++
			continue
		}
		if err := p.derive(ctx, b, eventID, o); err != nil {
			return res, err
		}
		res.Accepted++
		if o.Time.After(res.Newest) {
			res.Newest = o.Time
		}
	}
	return res, p.finish(ctx, b)
}

func (p *Processor) newBatch(tx pgx.Tx) *batch {
	return &batch{tx: tx, affected: map[string]time.Time{}, aliases: map[string]string{}, hosts: map[string]string{},
		services: map[[2]string][2]time.Time{}, replayed: map[string]bool{}, customRequests: map[string]bool{}}
}

// prepare answers, once per batch, what each observation would otherwise ask the database itself.
func (p *Processor) prepare(ctx context.Context, b *batch, obs []domain.Observation) error {
	var fps, epochs []string
	lo, hi := obs[0].Time, obs[0].Time
	for i := range obs {
		o := &obs[i]
		lo, hi = minTime(lo, o.Time), maxTime(hi, o.Time)
		if o.Source == domain.SourceBlackbox && o.ContentFP != "" {
			fps, epochs = append(fps, o.ContentFP), append(epochs, o.BlackboxEpoch)
		}
		if o.Kind == domain.KindCustom && o.RequestID != "" {
			b.customRequests[o.RequestID] = true
		}
	}
	if len(fps) > 0 {
		rows, err := b.tx.Query(ctx, `SELECT DISTINCT x.fp || '|' || x.epoch FROM unnest($1::text[], $2::text[]) AS x(fp, epoch)
			JOIN tide.observations o ON o.content_fp = x.fp AND o.blackbox_epoch <> x.epoch`, fps, epochs)
		if err != nil {
			return fmt.Errorf("database: checking replayed lines: %w", err)
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("database: checking replayed lines: %w", err)
		}
		for _, k := range keys {
			b.replayed[k] = true
		}
	}
	rows, err := b.tx.Query(ctx, `SELECT DISTINCT request_id FROM tide.events WHERE kind = 'custom' AND request_id IS NOT NULL
		AND occurred_at BETWEEN $1::timestamptz - interval '10 minutes' AND $2::timestamptz + interval '10 minutes'`, lo, hi)
	if err != nil {
		return fmt.Errorf("database: looking for custom events: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("database: looking for custom events: %w", err)
	}
	for _, id := range ids {
		b.customRequests[id] = true
	}
	return nil
}

// finish writes what the batch gathered, then recomputes the sessions it touched.
func (p *Processor) finish(ctx context.Context, b *batch) error {
	keys := make([][2]string, 0, len(b.services))
	for k := range b.services {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+"\x00"+keys[i][1] < keys[j][0]+"\x00"+keys[j][1] })
	for _, k := range keys {
		seen := b.services[k]
		_, err := b.tx.Exec(ctx, `INSERT INTO tide.project_services (project_id, service, first_seen, last_seen) VALUES ($1, $2, $3, $4)
			ON CONFLICT (project_id, service) DO UPDATE SET first_seen = LEAST(tide.project_services.first_seen, EXCLUDED.first_seen),
			last_seen = GREATEST(tide.project_services.last_seen, EXCLUDED.last_seen)`, k[0], k[1], seen[0], seen[1])
		if err != nil {
			return fmt.Errorf("database: noting a service: %w", err)
		}
	}
	return p.resession(ctx, b)
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (b *batch) touch(visitor string, t time.Time) {
	if visitor == "" {
		return
	}
	if cur, ok := b.affected[visitor]; !ok || t.Before(cur) {
		b.affected[visitor] = t
	}
}

func observationKey(o *domain.Observation) string {
	return o.Source + "|" + o.Partition + "|" + o.ExternalKey
}

func loadSuppressions(ctx context.Context, tx pgx.Tx, obs []domain.Observation) (map[string]bool, map[string]bool, error) {
	ips, keys := map[string]bool{}, map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT kind, value FROM tide.suppressions`)
	if err != nil {
		return nil, nil, fmt.Errorf("database: reading suppressions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return nil, nil, err
		}
		if kind == "ip" {
			ips[value] = true
		} else {
			keys[value] = true
		}
	}
	return ips, keys, rows.Err()
}

// insertObservation stores o, linked to its event, with its address; false means the source key was already stored.
func insertObservation(ctx context.Context, tx pgx.Tx, o *domain.Observation, eventID string) (bool, error) {
	var attrs any
	if len(o.Attrs) > 0 {
		b, err := json.Marshal(o.Attrs)
		if err != nil {
			return false, err
		}
		attrs = b
	}
	var ip any
	if o.IP.IsValid() {
		ip = o.IP
	}
	err := tx.QueryRow(ctx, `WITH o AS (INSERT INTO tide.observations (source, partition, external_key, kind, side, observed_at,
		event_name, action, project_alias, service, container, version, host, method, path, route, status, duration_ms,
		outcome, content_type, response_bytes, request_bytes, referrer, redirect_location, ray_id, ua_class, ua_browser,
		ua_os, country, ip_trust, request_id, ext_event_id, cache_status, security_action, security_source, rule_id,
		sample_interval, auth_allowed, auth_app, auth_action, attrs, level, blackbox_id, blackbox_epoch, content_fp,
		truncated, attrs_dropped, legacy, excluded, event_id, project_id, ua_token, ua_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,
		$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$53,$54)
		ON CONFLICT (source, partition, external_key) DO NOTHING RETURNING id),
		i AS (INSERT INTO tide.observation_ips (observation_id, ip) SELECT id, $52::inet FROM o WHERE $52::inet IS NOT NULL)
		SELECT id FROM o`,
		o.Source, o.Partition, o.ExternalKey, string(o.Kind), string(o.Side), o.Time,
		ns(o.EventName), ns(o.Action), ns(o.ProjectAlias), ns(o.Service), ns(o.Container), ns(o.Version), ns(o.Host),
		ns(o.Method), ns(o.Path), ns(o.Route), o.Status, o.DurationMS, ns(o.Outcome), ns(o.ContentType), o.ResponseBytes,
		o.RequestBytes, ns(o.Referrer), ns(o.RedirectLocation), ns(o.RayID), ns(o.UAClass), ns(o.UABrowser), ns(o.UAOS),
		ns(o.Country), int16(o.Trust), ns(o.RequestID), ns(o.ExtEventID), ns(o.CacheStatus), ns(o.SecurityAction),
		ns(o.SecuritySource), ns(o.RuleID), nz(o.SampleInterval), o.AuthAllowed, ns(o.AuthApp), ns(o.AuthAction), attrs,
		ns(o.Level), o.BlackboxID, ns(o.BlackboxEpoch), ns(o.ContentFP), o.Truncated, o.AttrsDropped, o.Legacy, ns(o.Excluded),
		eventID, ns(o.ProjectID), ip, ns(o.UAToken), nz(int(o.UAVersion)),
	).Scan(&o.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: storing an observation: %w", err)
	}
	return true, nil
}

// attach links an already-stored observation to its event and derives it again: for rebuilds.
func (p *Processor) attach(ctx context.Context, b *batch, o *domain.Observation) error {
	if err := p.resolveProject(ctx, b, o); err != nil {
		return err
	}
	eventID := domain.EventID(o.Source, o.Partition, o.ExternalKey)
	if _, err := b.tx.Exec(ctx, `UPDATE tide.observations SET event_id = $1, project_id = $2 WHERE id = $3`, eventID, ns(o.ProjectID), o.ID); err != nil {
		return fmt.Errorf("database: linking an observation: %w", err)
	}
	return p.derive(ctx, b, eventID, o)
}

var slugPattern = regexp.MustCompile(`[^a-z0-9-]+`)

// resolveProject maps a compose project through aliases, or a host for Cloudflare's observations.
func (p *Processor) resolveProject(ctx context.Context, b *batch, o *domain.Observation) error {
	tx := b.tx
	if o.ProjectAlias != "" {
		id, ok := b.aliases[o.ProjectAlias]
		if !ok {
			if cid, cok := p.Cfg.ProjectByName[o.ProjectAlias]; cok {
				id = cid
			} else {
				err := tx.QueryRow(ctx, `SELECT project_id FROM tide.project_aliases WHERE alias = $1`, o.ProjectAlias).Scan(&id)
				if errors.Is(err, pgx.ErrNoRows) && p.Cfg.Discovery.Projects {
					id = strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(o.ProjectAlias), "-"), "-")
					if len(id) > 63 {
						id = id[:63]
					}
					if id != "" {
						if _, err := tx.Exec(ctx, `INSERT INTO tide.projects (id, name, origin) VALUES ($1, $2, 'discovered') ON CONFLICT DO NOTHING`, id, o.ProjectAlias); err != nil {
							return fmt.Errorf("database: adding a discovered project: %w", err)
						}
						if _, err := tx.Exec(ctx, `INSERT INTO tide.project_aliases (alias, project_id, origin) VALUES ($1, $2, 'discovered') ON CONFLICT DO NOTHING`, o.ProjectAlias, id); err != nil {
							return fmt.Errorf("database: adding a discovered alias: %w", err)
						}
					}
				} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("database: resolving a project: %w", err)
				}
			}
			b.aliases[o.ProjectAlias] = id
		}
		o.ProjectID = id
	}
	if o.Host == "" {
		return p.noteService(ctx, b, o)
	}
	hostProject, known := b.hosts[o.Host]
	if !known {
		if id, ok := p.Cfg.HostProject[o.Host]; ok {
			hostProject = id
		} else {
			var conflict bool
			err := tx.QueryRow(ctx, `SELECT project_id, conflict FROM tide.project_hosts WHERE host = $1`, o.Host).Scan(&hostProject, &conflict)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				hostProject = ""
				if p.Cfg.Discovery.Hosts && o.ProjectID != "" && o.Side == domain.SideOrigin {
					if _, err := tx.Exec(ctx, `INSERT INTO tide.project_hosts (host, project_id, origin) VALUES ($1, $2, 'discovered') ON CONFLICT DO NOTHING`, o.Host, o.ProjectID); err != nil {
						return fmt.Errorf("database: adding a discovered host: %w", err)
					}
					hostProject = o.ProjectID
				}
			case err != nil:
				return fmt.Errorf("database: resolving a host: %w", err)
			case conflict:
				hostProject = ""
			}
		}
		b.hosts[o.Host] = hostProject
	}
	if o.ProjectID == "" {
		o.ProjectID = hostProject
	} else if hostProject != "" && hostProject != o.ProjectID && p.Cfg.HostProject[o.Host] == "" {
		// A discovered host seen from two projects is ambiguous from now on.
		if _, err := tx.Exec(ctx, `UPDATE tide.project_hosts SET conflict = true WHERE host = $1 AND origin = 'discovered'`, o.Host); err != nil {
			return fmt.Errorf("database: marking a host conflict: %w", err)
		}
		b.hosts[o.Host] = ""
	}
	return p.noteService(ctx, b, o)
}

func (p *Processor) noteService(ctx context.Context, b *batch, o *domain.Observation) error {
	if o.ProjectID == "" || o.Service == "" || o.Side != domain.SideOrigin && o.Kind != domain.KindCustom {
		return nil
	}
	k := [2]string{o.ProjectID, o.Service}
	seen, ok := b.services[k]
	if !ok {
		seen = [2]time.Time{o.Time, o.Time}
	}
	b.services[k] = [2]time.Time{minTime(seen[0], o.Time), maxTime(seen[1], o.Time)}
	return nil
}

// storedObservation is an observation with its address, read back for deriving an event.
type storedObservation struct {
	domain.Observation
}

const obsColumns = `o.id, o.source, o.partition, o.external_key, o.kind, o.side, o.observed_at, o.event_name, o.action,
	o.project_alias, o.project_id, o.service, o.host, o.method, o.path, o.route, o.status, o.duration_ms, o.outcome,
	o.content_type, o.response_bytes, o.referrer, o.ray_id, o.ua_class, o.ua_browser, o.ua_os, o.country, o.ip_trust,
	o.request_id, o.security_action, o.security_source, o.rule_id, o.sample_interval, o.auth_allowed, o.auth_app,
	o.attrs, o.blackbox_id, o.blackbox_epoch, o.legacy, o.excluded, o.ua_token, o.ua_version, i.ip`

func scanObservation(row pgx.Row) (domain.Observation, error) {
	var o domain.Observation
	var kind, side string
	var eventName, action, alias, project, service, host, method, path, route, outcome, ct, ref, ray, uac, uab, uao,
		country, reqID, secAction, secSource, rule, authApp, bbEpoch, excluded, token *string
	var sample *int
	var uaVersion *int16
	var trust int16
	var attrs []byte
	var ip *netip.Addr
	err := row.Scan(&o.ID, &o.Source, &o.Partition, &o.ExternalKey, &kind, &side, &o.Time, &eventName, &action, &alias,
		&project, &service, &host, &method, &path, &route, &o.Status, &o.DurationMS, &outcome, &ct, &o.ResponseBytes, &ref,
		&ray, &uac, &uab, &uao, &country, &trust, &reqID, &secAction, &secSource, &rule, &sample, &o.AuthAllowed, &authApp,
		&attrs, &o.BlackboxID, &bbEpoch, &o.Legacy, &excluded, &token, &uaVersion, &ip)
	if err != nil {
		return o, err
	}
	o.Kind, o.Side, o.Trust = domain.Kind(kind), domain.Side(side), domain.Trust(trust)
	o.Time = o.Time.UTC()
	o.EventName, o.Action, o.ProjectAlias, o.ProjectID, o.Service = sv(eventName), sv(action), sv(alias), sv(project), sv(service)
	o.Host, o.Method, o.Path, o.Route, o.Outcome, o.ContentType = sv(host), sv(method), sv(path), sv(route), sv(outcome), sv(ct)
	o.Referrer, o.RayID, o.UAClass, o.UABrowser, o.UAOS, o.Country = sv(ref), sv(ray), sv(uac), sv(uab), sv(uao), sv(country)
	o.RequestID, o.SecurityAction, o.SecuritySource, o.RuleID, o.AuthApp = sv(reqID), sv(secAction), sv(secSource), sv(rule), sv(authApp)
	o.BlackboxEpoch, o.Excluded, o.UAToken = sv(bbEpoch), sv(excluded), sv(token)
	if uaVersion != nil {
		o.UAVersion = *uaVersion
	}
	if sample != nil {
		o.SampleInterval = *sample
	}
	if len(attrs) > 0 {
		_ = json.Unmarshal(attrs, &o.Attrs)
	}
	if ip != nil {
		o.IP = *ip
	}
	return o, nil
}

// derive computes an event from its observation and stores it; visitors it leaves or joins are marked.
func (p *Processor) derive(ctx context.Context, b *batch, eventID string, o *domain.Observation) error {
	tx := b.tx
	var oldVisitor *string
	err := tx.QueryRow(ctx, `SELECT visitor_id FROM tide.events WHERE id = $1`, eventID).Scan(&oldVisitor)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("database: reading an event: %w", err)
	}
	e := p.compose(eventID, o)

	// A custom event without its own trusted address takes its request's visitor.
	if e.Kind == domain.KindCustom && e.VisitorID == "" && e.RequestID != "" && e.ProjectID != "" && e.Excluded == "" {
		var rel, vis *string
		err := tx.QueryRow(ctx, `SELECT id, visitor_id FROM tide.events WHERE request_id = $1 AND kind = 'http' AND project_id = $2
			AND occurred_at BETWEEN $3::timestamptz - interval '10 minutes' AND $3::timestamptz + interval '10 minutes'
			ORDER BY seq LIMIT 1`, e.RequestID, e.ProjectID, e.Time).Scan(&rel, &vis)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("database: finding a custom event's request: %w", err)
		}
		e.RelatedID, e.VisitorID = sv(rel), sv(vis)
	}
	if e.Kind == domain.KindSecurity && e.RayID != "" {
		var rel *string
		err := tx.QueryRow(ctx, `SELECT id FROM tide.events WHERE ray_id = $1 AND kind = 'http'
			AND occurred_at BETWEEN $2::timestamptz - $3::interval AND $2::timestamptz + $3::interval ORDER BY seq LIMIT 1`,
			e.RayID, e.Time, relateWindow).Scan(&rel)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("database: relating a security event: %w", err)
		}
		e.RelatedID = sv(rel)
	}
	if err := storeEvent(ctx, tx, e); err != nil {
		return err
	}
	if oldVisitor != nil && *oldVisitor != e.VisitorID {
		b.touch(*oldVisitor, e.Time)
	}
	if e.VisitorID != "" {
		b.touch(e.VisitorID, e.Time)
		if e.visitorIP.IsValid() {
			if err := upsertVisitor(ctx, tx, e); err != nil {
				return err
			}
		}
	}
	// Custom events of the same request that arrived first take this request's visitor now.
	if e.Kind == domain.KindHTTP && e.RequestID != "" && e.ProjectID != "" && b.customRequests[e.RequestID] {
		rows, err := tx.Query(ctx, `WITH old AS (
			  SELECT id, visitor_id FROM tide.events
			  WHERE kind = 'custom' AND request_id = $3 AND project_id = $4 AND excluded IS NULL
			    AND (related_event_id IS NULL OR related_event_id = $2) AND visitor_id IS DISTINCT FROM $1
			    AND occurred_at BETWEEN $5::timestamptz - interval '10 minutes' AND $5::timestamptz + interval '10 minutes'
			  FOR UPDATE)
			UPDATE tide.events e SET visitor_id = $1, related_event_id = $2, session_id = NULL FROM old WHERE e.id = old.id
			RETURNING e.occurred_at, old.visitor_id`,
			ns(e.VisitorID), e.ID, e.RequestID, e.ProjectID, e.Time)
		if err != nil {
			return fmt.Errorf("database: linking custom events to their request: %w", err)
		}
		type moved struct {
			at  time.Time
			old *string
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (moved, error) {
			var m moved
			return m, r.Scan(&m.at, &m.old)
		})
		if err != nil {
			return fmt.Errorf("database: linking custom events to their request: %w", err)
		}
		for _, m := range list {
			b.touch(e.VisitorID, m.at)
			if m.old != nil {
				b.touch(*m.old, m.at)
			}
		}
	}
	return nil
}

// event is a derived canonical event before it's stored.
type event struct {
	ID                                      string
	Kind                                    domain.Kind
	Seq                                     int64
	Time                                    time.Time
	ProjectID, Service, Host, Method, Path  string
	Route, EventName, Action                string
	Status, OriginStatus, EdgeStatus        *int
	Duration, OriginBytes, EdgeBytes        *int64
	ContentType, Referrer, RefHost, RefPath string
	RayID, RequestID                        string
	HasOrigin, HasEdge                      bool
	Trust                                   domain.Trust
	VisitorID                               string
	visitorIP                               netip.Addr
	Class                                   domain.Class
	Legacy, Sampled                         bool
	SampleInterval                          int
	SecAction, SecSource, RuleID, AuthApp   string
	AuthAllowed                             *bool
	RelatedID, Outcome                      string
	Country                                 string
	Client                                  client
	Attrs                                   map[string]any
	Sources                                 []string
	Excluded                                string
}

// client is what an event's User-Agent and address say about the software that sent it.
type client struct {
	Class, Browser, OS            string
	Basis                         string // user_agent, historical, not_logged or none
	Token, Agent, Category        string
	Verification, ReferrerService string
}

// clientOf classifies an observation's client; a cataloged agent is checked against its operator's list.
func clientOf(o *domain.Observation, refHost string, ranges domain.Ranges) client {
	c := client{Class: o.UAClass, Browser: o.UABrowser, OS: o.UAOS, Token: o.UAToken}
	switch c.Class {
	case "bot":
		c.Class = domain.ClassAutomated
	case domain.ClassBrowser, domain.ClassAutomated, domain.ClassOther:
	default:
		c.Class = domain.ClassUnknown
	}
	switch {
	case c.Class == domain.ClassUnknown && o.Legacy:
		// A hand-written request line never carried the client, so there was nothing to read.
		c.Basis = "not_logged"
	case c.Class == domain.ClassUnknown:
		c.Basis = "none"
	case o.UAVersion == 0:
		c.Basis = "historical"
	default:
		c.Basis = "user_agent"
	}
	if c.Class == domain.ClassAutomated {
		a, cat := domain.Identify(c.Token)
		c.Category = cat
		if a != nil {
			c.Agent = a.ID
			c.Verification = ranges.Verify(a, o.IP, o.Trust)
		}
	} else {
		c.Token = ""
	}
	c.ReferrerService = domain.AIServiceOf(refHost)
	return c
}

// compose derives an event's fields from its observation.
func (p *Processor) compose(id string, o *domain.Observation) event {
	e := event{ID: id, Kind: o.Kind, Seq: o.ID, Time: o.Time, EventName: o.EventName, Action: o.Action,
		RequestID: o.RequestID, ProjectID: o.ProjectID, Service: o.Service, Host: o.Host, Method: o.Method, Path: o.Path,
		Route: o.Route, ContentType: o.ContentType, Referrer: o.Referrer, RayID: o.RayID, Outcome: o.Outcome,
		Country: o.Country, Status: o.Status, Duration: o.DurationMS, Legacy: o.Legacy, Excluded: o.Excluded,
		Sources: []string{o.Source}, Trust: o.Trust}
	if e.Referrer != "" {
		e.RefHost, e.RefPath, _ = domain.Referrer(e.Referrer)
	}
	switch o.Side {
	case domain.SideOrigin:
		e.HasOrigin, e.OriginStatus, e.OriginBytes = true, o.Status, o.ResponseBytes
	case domain.SideEdge:
		e.HasEdge, e.EdgeStatus, e.EdgeBytes = true, o.Status, o.ResponseBytes
	}
	e.SecAction, e.SecSource, e.RuleID = o.SecurityAction, o.SecuritySource, o.RuleID
	e.AuthAllowed, e.AuthApp, e.SampleInterval = o.AuthAllowed, o.AuthApp, o.SampleInterval
	e.Sampled = o.Kind == domain.KindSecurity
	e.Attrs = o.Attrs
	e.Client = clientOf(o, e.RefHost, p.Ranges())
	// An unverified address alone never makes a visitor.
	if e.Excluded == "" && o.IP.IsValid() && o.Trust.Associable() {
		e.visitorIP = o.IP
		e.VisitorID = domain.VisitorID(p.Key, domain.EpochOf(e.Time), o.IP)
	}
	e.Class = p.Rules.Classify(domain.Facts{Kind: e.Kind, Method: e.Method, Path: e.Path, Status: e.Status,
		ContentType: e.ContentType, Legacy: e.Legacy, Excluded: e.Excluded})
	return e
}

func storeEvent(ctx context.Context, tx pgx.Tx, e event) error {
	var attrs any
	if len(e.Attrs) > 0 {
		b, _ := json.Marshal(e.Attrs)
		attrs = b
	}
	_, err := tx.Exec(ctx, `INSERT INTO tide.events (id, seq, kind, occurred_at, project_id, service, host, method, path, route,
		event_name, action, status, origin_status, edge_status, duration_ms, content_type, origin_bytes, edge_bytes, referrer,
		referrer_host, referrer_path, ray_id, request_id, has_origin, has_edge, merge_state, ip_trust, ip_conflict, visitor_id,
		excluded, is_page_view, page_view_basis, meaningful, background, static, legacy, sampled, sample_interval,
		security_action, security_source, rule_id, auth_allowed, auth_app, related_event_id, outcome, ua_class, ua_browser,
		ua_os, country, attrs, sources, agent_id, agent_category, agent_token, agent_verification, client_basis, referrer_service, automation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,
		$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52,$53,$54,$55,$56,$57,$58,NULL)
		ON CONFLICT (id) DO UPDATE SET seq = EXCLUDED.seq, kind = EXCLUDED.kind, occurred_at = EXCLUDED.occurred_at,
		project_id = EXCLUDED.project_id, service = EXCLUDED.service, host = EXCLUDED.host, method = EXCLUDED.method,
		path = EXCLUDED.path, route = EXCLUDED.route, event_name = EXCLUDED.event_name, action = EXCLUDED.action,
		status = EXCLUDED.status, origin_status = EXCLUDED.origin_status, edge_status = EXCLUDED.edge_status,
		duration_ms = EXCLUDED.duration_ms, content_type = EXCLUDED.content_type, origin_bytes = EXCLUDED.origin_bytes,
		edge_bytes = EXCLUDED.edge_bytes, referrer = EXCLUDED.referrer, referrer_host = EXCLUDED.referrer_host,
		referrer_path = EXCLUDED.referrer_path, ray_id = EXCLUDED.ray_id, request_id = EXCLUDED.request_id,
		has_origin = EXCLUDED.has_origin, has_edge = EXCLUDED.has_edge, merge_state = EXCLUDED.merge_state,
		ip_trust = EXCLUDED.ip_trust, ip_conflict = EXCLUDED.ip_conflict, visitor_id = EXCLUDED.visitor_id,
		excluded = EXCLUDED.excluded, is_page_view = EXCLUDED.is_page_view, page_view_basis = EXCLUDED.page_view_basis,
		meaningful = EXCLUDED.meaningful, background = EXCLUDED.background, static = EXCLUDED.static,
		legacy = EXCLUDED.legacy, sampled = EXCLUDED.sampled, sample_interval = EXCLUDED.sample_interval,
		security_action = EXCLUDED.security_action, security_source = EXCLUDED.security_source, rule_id = EXCLUDED.rule_id,
		auth_allowed = EXCLUDED.auth_allowed, auth_app = EXCLUDED.auth_app, related_event_id = EXCLUDED.related_event_id,
		outcome = EXCLUDED.outcome, ua_class = EXCLUDED.ua_class, ua_browser = EXCLUDED.ua_browser, ua_os = EXCLUDED.ua_os,
		country = EXCLUDED.country, attrs = EXCLUDED.attrs, sources = EXCLUDED.sources, agent_id = EXCLUDED.agent_id,
		agent_category = EXCLUDED.agent_category, agent_token = EXCLUDED.agent_token,
		agent_verification = EXCLUDED.agent_verification, client_basis = EXCLUDED.client_basis,
		referrer_service = EXCLUDED.referrer_service, automation = NULL,
		session_id = CASE WHEN tide.events.visitor_id IS DISTINCT FROM EXCLUDED.visitor_id THEN NULL ELSE tide.events.session_id END`,
		e.ID, e.Seq, string(e.Kind), e.Time, ns(e.ProjectID), ns(e.Service), ns(e.Host), ns(e.Method), ns(e.Path),
		ns(e.Route), ns(e.EventName), ns(e.Action), e.Status, e.OriginStatus, e.EdgeStatus, e.Duration, ns(e.ContentType),
		e.OriginBytes, e.EdgeBytes, ns(e.Referrer), ns(e.RefHost), ns(e.RefPath), ns(e.RayID), ns(e.RequestID), e.HasOrigin,
		e.HasEdge, "single", int16(e.Trust), false, ns(e.VisitorID), ns(e.Excluded), e.Class.PageView,
		ns(e.Class.PageViewBasis), e.Class.Meaningful, e.Class.Background, e.Class.Static, e.Legacy, e.Sampled,
		nz(e.SampleInterval), ns(e.SecAction), ns(e.SecSource), ns(e.RuleID), e.AuthAllowed, ns(e.AuthApp), ns(e.RelatedID),
		ns(e.Outcome), e.Client.Class, ns(e.Client.Browser), ns(e.Client.OS), ns(e.Country), attrs, e.Sources,
		ns(e.Client.Agent), ns(e.Client.Category), ns(e.Client.Token), ns(e.Client.Verification), e.Client.Basis,
		ns(e.Client.ReferrerService))
	if err != nil {
		return fmt.Errorf("database: storing an event: %w", err)
	}
	return nil
}

func upsertVisitor(ctx context.Context, tx pgx.Tx, e event) error {
	// A visitor's client is its browser's: a script on the same address, or a request with no
	// User-Agent, doesn't replace it.
	c := e.Client
	if c.Class == domain.ClassAutomated || c.Class == domain.ClassUnknown {
		c = client{}
	}
	_, err := tx.Exec(ctx, `WITH v AS (INSERT INTO tide.visitors (id, epoch, first_seen, last_seen, ua_class, ua_browser, ua_os, country)
		VALUES ($1, $2, $3, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET first_seen = LEAST(tide.visitors.first_seen, EXCLUDED.first_seen),
		last_seen = GREATEST(tide.visitors.last_seen, EXCLUDED.last_seen),
		ua_class = COALESCE(EXCLUDED.ua_class, tide.visitors.ua_class), ua_browser = COALESCE(EXCLUDED.ua_browser, tide.visitors.ua_browser),
		ua_os = COALESCE(EXCLUDED.ua_os, tide.visitors.ua_os), country = COALESCE(EXCLUDED.country, tide.visitors.country)
		RETURNING id)
		INSERT INTO tide.visitor_ips (visitor_id, ip, first_seen, last_seen) SELECT id, $8, $3, $3 FROM v
		ON CONFLICT (visitor_id, ip) DO UPDATE SET first_seen = LEAST(tide.visitor_ips.first_seen, EXCLUDED.first_seen),
		last_seen = GREATEST(tide.visitor_ips.last_seen, EXCLUDED.last_seen)`,
		e.VisitorID, domain.EpochOf(e.Time), e.Time, ns(c.Class), ns(c.Browser), ns(c.OS), ns(e.Country), e.visitorIP)
	if err != nil {
		return fmt.Errorf("database: storing a visitor: %w", err)
	}
	return nil
}

// resession recomputes sessions for every visitor a batch touched, from the last session that started
// before the earliest change: earlier sessions can't change, since their boundaries lie between unchanged events.
func (p *Processor) resession(ctx context.Context, b *batch) error {
	visitors := make([]string, 0, len(b.affected))
	for v := range b.affected {
		visitors = append(visitors, v)
	}
	sort.Strings(visitors)
	for _, v := range visitors {
		if err := p.resessionVisitor(ctx, b.tx, v, b.affected[v]); err != nil {
			return err
		}
	}
	return nil
}

type sessionRow struct {
	domain.SessionEvent
	project, referrer, class, agent string
	pageView                        bool
	kind                            string
	status                          int
}

// groupSQL is an event's client group: each automated client gets its own, requests from clients
// that are neither a browser nor declared automation share 'u', and browsers share 'h' with the
// events that carry no client (sign-in decisions, custom events), so a script never joins or
// splits a person's session. A browser request its session's behaviour made automated stays in 'h'.
const groupSQL = `CASE WHEN ua_class = 'automated' AND automation IS NULL THEN 'a:' || COALESCE(agent_id, '~' || agent_token, '~')
	WHEN ua_class = 'other' OR (kind = 'http' AND ua_class = 'unknown') THEN 'u' ELSE 'h' END`

func (p *Processor) resessionVisitor(ctx context.Context, tx pgx.Tx, visitor string, changed time.Time) error {
	// The groups that can change: those with a session reaching the change, or events after it.
	rows, err := tx.Query(ctx, `SELECT client_group FROM tide.sessions WHERE visitor_id = $1 AND ended_at >= $2
		UNION SELECT `+groupSQL+` FROM tide.events WHERE visitor_id = $1 AND meaningful AND occurred_at >= $2 ORDER BY 1`, visitor, changed)
	if err != nil {
		return fmt.Errorf("database: finding a visitor's client groups: %w", err)
	}
	groups, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("database: finding a visitor's client groups: %w", err)
	}
	// Every group is cleared before any is rebuilt: a request that moved to another group may
	// start a session there with the ID its old session had.
	starts := make([]groupStart, 0, len(groups))
	for _, g := range groups {
		s, err := clearGroup(ctx, tx, visitor, g, changed)
		if err != nil {
			return err
		}
		starts = append(starts, s)
	}
	for _, s := range starts {
		if err := p.resessionGroup(ctx, tx, visitor, s); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE tide.visitors v SET events = c.n, page_views = c.pv, first_seen = c.first, last_seen = c.last,
		sessions = (SELECT count(*) FROM tide.sessions s WHERE s.visitor_id = v.id)
		FROM (SELECT count(*) AS n, count(*) FILTER (WHERE is_page_view) AS pv, min(occurred_at) AS first, max(occurred_at) AS last
		      FROM tide.events WHERE visitor_id = $1) c WHERE v.id = $1 AND c.n > 0`, visitor)
	if err != nil {
		return fmt.Errorf("database: counting a visitor: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM tide.visitors WHERE id = $1`, visitor); err != nil {
			return fmt.Errorf("database: removing an empty visitor: %w", err)
		}
	}
	return nil
}

// groupStart is where a client group's sessions are recomputed from.
type groupStart struct {
	group      string
	lo         time.Time
	hasEarlier bool
}

// clearGroup deletes a client group's sessions from the last one that started before the change.
func clearGroup(ctx context.Context, tx pgx.Tx, visitor, group string, changed time.Time) (groupStart, error) {
	lo := time.Time{}
	hasEarlier := false
	err := tx.QueryRow(ctx, `SELECT started_at FROM tide.sessions WHERE visitor_id = $1 AND client_group = $2 AND started_at < $3
		ORDER BY started_at DESC LIMIT 1`, visitor, group, changed).Scan(&lo)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		lo = time.Unix(0, 0).UTC()
	case err != nil:
		return groupStart{}, fmt.Errorf("database: finding where sessions change: %w", err)
	default:
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tide.sessions WHERE visitor_id = $1 AND client_group = $2 AND started_at < $3)`,
			visitor, group, lo).Scan(&hasEarlier); err != nil {
			return groupStart{}, fmt.Errorf("database: looking for earlier sessions: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `WITH gone AS (DELETE FROM tide.sessions WHERE visitor_id = $1 AND client_group = $2 AND started_at >= $3 RETURNING id)
		UPDATE tide.events SET session_id = NULL WHERE session_id IN (SELECT id FROM gone)`, visitor, group, lo); err != nil {
		return groupStart{}, fmt.Errorf("database: clearing sessions: %w", err)
	}
	return groupStart{group: group, lo: lo, hasEarlier: hasEarlier}, nil
}

// resessionGroup recomputes one client group's sessions from where clearGroup left off.
func (p *Processor) resessionGroup(ctx context.Context, tx pgx.Tx, visitor string, gs groupStart) error {
	group, lo, hasEarlier := gs.group, gs.lo, gs.hasEarlier
	if group == "h" {
		// Behaviour is judged again for every session recomputed here, so a verdict never outlives its session.
		if _, err := tx.Exec(ctx, `UPDATE tide.events SET ua_class = 'browser', agent_category = NULL, automation = NULL
			WHERE visitor_id = $1 AND automation IS NOT NULL AND occurred_at >= $2`, visitor, lo); err != nil {
			return fmt.Errorf("database: clearing automation verdicts: %w", err)
		}
	}
	// A session that started before lo can't have ended after it, or lo would be inside it.
	rows, err := tx.Query(ctx, `SELECT id, seq, occurred_at, COALESCE(host, ''), COALESCE(path, ''), COALESCE(referrer_host, ''),
		COALESCE(referrer_path, ''), COALESCE(project_id, ''), COALESCE(referrer, ''), is_page_view, ua_class, COALESCE(agent_id, ''),
		kind, COALESCE(status, 0)
		FROM tide.events WHERE visitor_id = $1 AND meaningful AND occurred_at >= $2 AND `+groupSQL+` = $3
		ORDER BY occurred_at, seq`, visitor, lo, group)
	if err != nil {
		return fmt.Errorf("database: reading a visitor's events: %w", err)
	}
	evs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (sessionRow, error) {
		var s sessionRow
		err := r.Scan(&s.ID, &s.Seq, &s.Time, &s.Host, &s.Path, &s.RefHost, &s.RefPath, &s.project, &s.referrer, &s.pageView, &s.class, &s.agent,
			&s.kind, &s.status)
		s.Time = s.Time.UTC()
		return s, err
	})
	if err != nil {
		return fmt.Errorf("database: reading a visitor's events: %w", err)
	}
	plain := make([]domain.SessionEvent, len(evs))
	byID := make(map[string]sessionRow, len(evs))
	for i, e := range evs {
		plain[i] = e.SessionEvent
		byID[e.ID] = e
	}
	for i, part := range p.Sessions.Split(plain) {
		start, end := byID[part[0].ID], byID[part[len(part)-1].ID]
		// Entry and exit are the first and last page viewed; a session without one uses its first and last event.
		first, last := start, end
		for j := len(part) - 1; j >= 0; j-- {
			if e := byID[part[j].ID]; e.pageView {
				first = e
			}
		}
		for j := 0; j < len(part); j++ {
			if e := byID[part[j].ID]; e.pageView {
				last = e
			}
		}
		id := domain.SessionID(visitor, start.ID)
		ids := make([]string, len(part))
		classes := map[string]bool{}
		var hits []domain.Hit
		for j, g := range part {
			ids[j] = g.ID
			e := byID[g.ID]
			classes[e.class] = true
			if e.kind == string(domain.KindHTTP) && e.class == domain.ClassBrowser {
				hits = append(hits, domain.Hit{Time: e.Time, Path: e.Path, Status: e.status, PageView: e.pageView})
			}
		}
		class, automation := domain.ClassUnknown, ""
		switch {
		case strings.HasPrefix(group, "a:"):
			class = domain.ClassAutomated
		case group == "h" && classes[domain.ClassBrowser]:
			class = domain.ClassBrowser
			if automation = domain.SessionAutomation(hits); automation != "" {
				class = domain.ClassAutomated
			}
		case classes[domain.ClassOther]:
			class = domain.ClassOther
		}
		_, err := tx.Exec(ctx, `INSERT INTO tide.sessions (id, visitor_id, started_at, ended_at, events, page_views, entry_event_id,
			exit_event_id, entry_project, entry_host, entry_path, exit_project, exit_host, exit_path, referrer, referrer_host, is_returning,
			client_group, traffic_class, agent_id, referrer_service, automation)
			VALUES ($1, $2, $3, $4, 0, 0, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
			id, visitor, start.Time, end.Time, first.ID, last.ID, ns(first.project), ns(first.Host), ns(first.Path),
			ns(last.project), ns(last.Host), ns(last.Path), ns(first.referrer), ns(first.RefHost), hasEarlier || i > 0,
			group, class, ns(start.agent), ns(domain.AIServiceOf(first.RefHost)), ns(automation))
		if err != nil {
			return fmt.Errorf("database: storing a session: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE tide.events SET session_id = $1 WHERE id = ANY($2)`, id, ids); err != nil {
			return fmt.Errorf("database: assigning a session: %w", err)
		}
		// Context (assets, background requests, security actions) joins only inside the session's span and group.
		if _, err := tx.Exec(ctx, `UPDATE tide.events SET session_id = $1 WHERE visitor_id = $2 AND NOT meaningful
			AND session_id IS NULL AND occurred_at BETWEEN $3 AND $4 AND `+groupSQL+` = $5`, id, visitor, start.Time, end.Time, group); err != nil {
			return fmt.Errorf("database: attaching context to a session: %w", err)
		}
		if automation != "" {
			// Its browser requests, context included, count as automated from here on; the User-Agent's verdict is the reset above's.
			if _, err := tx.Exec(ctx, `UPDATE tide.events SET ua_class = 'automated', agent_category = $2, automation = $3
				WHERE session_id = $1 AND ua_class = 'browser'`, id, domain.CatUndeclared, automation); err != nil {
				return fmt.Errorf("database: marking a session's requests automated: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE tide.sessions s SET events = c.n, page_views = c.pv, projects = c.projects
			FROM (SELECT count(*) AS n, count(*) FILTER (WHERE is_page_view) AS pv,
			             COALESCE(array_agg(DISTINCT project_id ORDER BY project_id) FILTER (WHERE project_id IS NOT NULL), '{}') AS projects
			      FROM tide.events WHERE session_id = $1) c WHERE s.id = $1`, id); err != nil {
			return fmt.Errorf("database: counting a session: %w", err)
		}
	}
	return nil
}

// Enrich classifies stored Blackbox requests again from the User-Agent their line carried, for
// requests stored before the current rules; obs are the lines read again, matched by fingerprint.
func (p *Processor) Enrich(ctx context.Context, tx pgx.Tx, obs []domain.Observation) (int, error) {
	var fps, classes, tokens, browsers, systems []string
	for _, o := range obs {
		if o.Kind != domain.KindHTTP || o.ContentFP == "" || o.UAVersion == 0 {
			continue
		}
		fps, classes, tokens = append(fps, o.ContentFP), append(classes, o.UAClass), append(tokens, o.UAToken)
		browsers, systems = append(browsers, o.UABrowser), append(systems, o.UAOS)
	}
	if len(fps) == 0 {
		return 0, nil
	}
	rows, err := tx.Query(ctx, `UPDATE tide.observations o SET ua_class = x.class, ua_token = NULLIF(x.token, ''),
		ua_browser = NULLIF(x.browser, ''), ua_os = NULLIF(x.os, ''), ua_version = $6
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS x(fp, class, token, browser, os)
		WHERE o.content_fp = x.fp AND o.source = 'blackbox' AND o.kind = 'http' AND o.ua_version IS NULL
		RETURNING o.id`, fps, classes, tokens, browsers, systems, domain.UARules)
	if err != nil {
		return 0, fmt.Errorf("database: classifying stored requests again: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, fmt.Errorf("database: classifying stored requests again: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	rows, err = tx.Query(ctx, `SELECT `+obsColumns+` FROM tide.observations o
		LEFT JOIN tide.observation_ips i ON i.observation_id = o.id WHERE o.id = ANY($1) ORDER BY o.id`, ids)
	if err != nil {
		return 0, fmt.Errorf("database: reading observations: %w", err)
	}
	stored, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.Observation, error) { return scanObservation(r) })
	if err != nil {
		return 0, fmt.Errorf("database: reading observations: %w", err)
	}
	return len(stored), p.Reprocess(ctx, tx, stored)
}

// Reverify checks the agents a newly loaded list covers, for events still unverified because no
// list was loaded when they arrived. Decided events keep the verdict their list gave at the time.
func (p *Processor) Reverify(ctx context.Context, tx pgx.Tx, list string) (int64, error) {
	agents := domain.AgentsVerifiedBy(list)
	if len(agents) == 0 {
		return 0, nil
	}
	tag, err := tx.Exec(ctx, `UPDATE tide.events e SET agent_verification = CASE WHEN EXISTS (
		    SELECT 1 FROM tide.agent_ranges r WHERE r.list_id = $1 AND r.prefix >>= i.ip) THEN 'verified' ELSE 'failed' END
		FROM tide.observations o JOIN tide.observation_ips i ON i.observation_id = o.id
		WHERE o.event_id = e.id AND o.ip_trust >= $3 AND e.agent_id = ANY($2) AND e.agent_verification = 'unverified'`,
		list, agents, int16(domain.TrustOrigin))
	if err != nil {
		return 0, fmt.Errorf("database: verifying agents against %s: %w", list, err)
	}
	return tag.RowsAffected(), nil
}

// ns is a nullable string: empty is NULL.
func ns(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nz is a nullable integer: zero is NULL.
func nz(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func sv(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Reprocess folds already-stored observations, in the given order, as Apply would: for rebuilds.
func (p *Processor) Reprocess(ctx context.Context, tx pgx.Tx, obs []domain.Observation) error {
	if len(obs) == 0 {
		return nil
	}
	b := p.newBatch(tx)
	if err := p.prepare(ctx, b, obs); err != nil {
		return err
	}
	for i := range obs {
		obs[i].ProjectID = "" // resolved again under the current settings
		if err := p.attach(ctx, b, &obs[i]); err != nil {
			return err
		}
	}
	return p.finish(ctx, b)
}

// Resession recomputes the given visitors' sessions from each one's earliest changed time.
func (p *Processor) Resession(ctx context.Context, tx pgx.Tx, visitors map[string]time.Time) error {
	b := p.newBatch(tx)
	b.affected = visitors
	return p.resession(ctx, b)
}

// ReadObservations reads stored observations with ids above after, oldest first.
func ReadObservations(ctx context.Context, tx pgx.Tx, after int64, limit int) ([]domain.Observation, error) {
	rows, err := tx.Query(ctx, `SELECT `+obsColumns+` FROM tide.observations o
		LEFT JOIN tide.observation_ips i ON i.observation_id = o.id WHERE o.id > $1 ORDER BY o.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("database: reading observations: %w", err)
	}
	obs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.Observation, error) { return scanObservation(r) })
	if err != nil {
		return nil, fmt.Errorf("database: reading observations: %w", err)
	}
	return obs, nil
}
