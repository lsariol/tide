package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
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
	// edgeOpen is false when no edge-only request can be waiting for its origin side, so origin
	// observations skip the merge lookup; with Logpush off that's always the case.
	edgeOpen bool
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
		eventID, merge, err := p.target(ctx, b, o)
		if err != nil {
			return res, err
		}
		inserted, err := insertObservation(ctx, tx, o, eventID)
		if err != nil {
			return res, err
		}
		if !inserted {
			res.Deduplicated++
			continue
		}
		if err := p.derive(ctx, b, eventID, merge, o); err != nil {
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
		if o.Kind == domain.KindHTTP && o.Side == domain.SideEdge {
			b.edgeOpen = true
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
	tol := p.Cfg.Merge.Tolerance
	if !b.edgeOpen {
		err := b.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tide.events WHERE kind = 'http' AND has_edge AND NOT has_origin
			AND ray_id IS NOT NULL AND occurred_at BETWEEN $1::timestamptz - $3::interval AND $2::timestamptz + $3::interval)`, lo, hi, tol).Scan(&b.edgeOpen)
		if err != nil {
			return fmt.Errorf("database: looking for edge-only requests: %w", err)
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
		truncated, attrs_dropped, legacy, excluded, event_id, project_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,
		$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51)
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
		eventID, ns(o.ProjectID), ip,
	).Scan(&o.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: storing an observation: %w", err)
	}
	return true, nil
}

// target is the event o belongs to: the other side's, when it merges, or its own.
func (p *Processor) target(ctx context.Context, b *batch, o *domain.Observation) (string, string, error) {
	eventID, merge := "", "single"
	if o.Kind == domain.KindHTTP && o.RayID != "" && (o.Side == domain.SideEdge || b.edgeOpen) {
		id, state, err := p.mergeTarget(ctx, b.tx, o)
		if err != nil {
			return "", "", err
		}
		eventID, merge = id, state
	}
	if eventID == "" {
		eventID = domain.EventID(o.Source, o.Partition, o.ExternalKey)
	}
	return eventID, merge, nil
}

// attach links an already-stored observation to its event and derives it again: for rebuilds.
func (p *Processor) attach(ctx context.Context, b *batch, o *domain.Observation) error {
	if err := p.resolveProject(ctx, b, o); err != nil {
		return err
	}
	eventID, merge, err := p.target(ctx, b, o)
	if err != nil {
		return err
	}
	if _, err := b.tx.Exec(ctx, `UPDATE tide.observations SET event_id = $1, project_id = $2 WHERE id = $3`, eventID, ns(o.ProjectID), o.ID); err != nil {
		return fmt.Errorf("database: linking an observation: %w", err)
	}
	return p.derive(ctx, b, eventID, merge, o)
}

// mergeTarget finds the one event o observes from the other side: same Ray, method, path, host or
// project, within the tolerance. Several candidates leave o separate and marked ambiguous.
func (p *Processor) mergeTarget(ctx context.Context, tx pgx.Tx, o *domain.Observation) (string, string, error) {
	tol := p.Cfg.Merge.Tolerance
	sideCol := "has_origin"
	if o.Side == domain.SideEdge {
		sideCol = "has_edge"
	}
	rows, err := tx.Query(ctx, `SELECT id FROM tide.events
		WHERE ray_id = $1 AND kind = 'http' AND NOT `+sideCol+`
		  AND method IS NOT DISTINCT FROM $2 AND path IS NOT DISTINCT FROM $3
		  AND occurred_at BETWEEN $4::timestamptz - $5::interval AND $4::timestamptz + $5::interval
		  AND (($6::text IS NOT NULL AND host = $6) OR (($6::text IS NULL OR host IS NULL) AND project_id IS NOT NULL AND project_id = $7))
		ORDER BY seq FOR UPDATE`,
		o.RayID, ns(o.Method), ns(o.Path), o.Time, tol, ns(o.Host), ns(o.ProjectID))
	if err != nil {
		return "", "", fmt.Errorf("database: looking for the other side of a request: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", "", fmt.Errorf("database: looking for the other side of a request: %w", err)
	}
	switch len(ids) {
	case 0:
		return "", "single", nil
	case 1:
		return ids[0], "merged", nil
	}
	return "", "ambiguous", nil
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
	o.attrs, o.blackbox_id, o.blackbox_epoch, o.legacy, o.excluded, i.ip`

func scanObservation(row pgx.Row) (domain.Observation, error) {
	var o domain.Observation
	var kind, side string
	var eventName, action, alias, project, service, host, method, path, route, outcome, ct, ref, ray, uac, uab, uao,
		country, reqID, secAction, secSource, rule, authApp, bbEpoch, excluded *string
	var sample *int
	var trust int16
	var attrs []byte
	var ip *netip.Addr
	err := row.Scan(&o.ID, &o.Source, &o.Partition, &o.ExternalKey, &kind, &side, &o.Time, &eventName, &action, &alias,
		&project, &service, &host, &method, &path, &route, &o.Status, &o.DurationMS, &outcome, &ct, &o.ResponseBytes, &ref,
		&ray, &uac, &uab, &uao, &country, &trust, &reqID, &secAction, &secSource, &rule, &sample, &o.AuthAllowed, &authApp,
		&attrs, &o.BlackboxID, &bbEpoch, &o.Legacy, &excluded, &ip)
	if err != nil {
		return o, err
	}
	o.Kind, o.Side, o.Trust = domain.Kind(kind), domain.Side(side), domain.Trust(trust)
	o.Time = o.Time.UTC()
	o.EventName, o.Action, o.ProjectAlias, o.ProjectID, o.Service = sv(eventName), sv(action), sv(alias), sv(project), sv(service)
	o.Host, o.Method, o.Path, o.Route, o.Outcome, o.ContentType = sv(host), sv(method), sv(path), sv(route), sv(outcome), sv(ct)
	o.Referrer, o.RayID, o.UAClass, o.UABrowser, o.UAOS, o.Country = sv(ref), sv(ray), sv(uac), sv(uab), sv(uao), sv(country)
	o.RequestID, o.SecurityAction, o.SecuritySource, o.RuleID, o.AuthApp = sv(reqID), sv(secAction), sv(secSource), sv(rule), sv(authApp)
	o.BlackboxEpoch, o.Excluded = sv(bbEpoch), sv(excluded)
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

// derive computes an event from all its observations and stores it; visitors it leaves or joins are marked.
// o is the observation just linked: an event with o's own ID is new, so o is all it has.
func (p *Processor) derive(ctx context.Context, b *batch, eventID, merge string, o *domain.Observation) error {
	tx := b.tx
	obs := []domain.Observation{*o}
	var oldVisitor *string
	if eventID != domain.EventID(o.Source, o.Partition, o.ExternalKey) {
		rows, err := tx.Query(ctx, `SELECT `+obsColumns+` FROM tide.observations o
			LEFT JOIN tide.observation_ips i ON i.observation_id = o.id WHERE o.event_id = $1 ORDER BY o.id`, eventID)
		if err != nil {
			return fmt.Errorf("database: reading an event's observations: %w", err)
		}
		if obs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.Observation, error) { return scanObservation(r) }); err != nil {
			return fmt.Errorf("database: reading an event's observations: %w", err)
		}
		var oldState string
		err = tx.QueryRow(ctx, `SELECT visitor_id, merge_state FROM tide.events WHERE id = $1`, eventID).Scan(&oldVisitor, &oldState)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("database: reading an event: %w", err)
		}
		if oldState == "ambiguous" && merge == "single" {
			merge = "ambiguous"
		}
	}
	e := p.compose(eventID, obs, merge)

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
			e.RayID, e.Time, p.Cfg.Merge.Tolerance).Scan(&rel)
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
	Merge                                   string
	Trust                                   domain.Trust
	Conflict                                bool
	VisitorID                               string
	visitorIP                               netip.Addr
	Class                                   domain.Class
	Legacy, Sampled                         bool
	SampleInterval                          int
	SecAction, SecSource, RuleID, AuthApp   string
	AuthAllowed                             *bool
	RelatedID, Outcome                      string
	UAClass, UABrowser, UAOS, Country       string
	Attrs                                   map[string]any
	Sources                                 []string
	Excluded                                string
}

// compose derives an event's fields: the edge for what the client got, the origin for timing and type.
func (p *Processor) compose(id string, obs []domain.Observation, merge string) event {
	first := obs[0]
	e := event{ID: id, Kind: first.Kind, Seq: first.ID, Time: first.Time, Merge: merge,
		EventName: first.EventName, Action: first.Action, RequestID: first.RequestID}
	var origin, edge *domain.Observation
	for i := range obs {
		o := &obs[i]
		switch o.Side {
		case domain.SideOrigin:
			if origin == nil {
				origin = o
			}
		case domain.SideEdge:
			if edge == nil {
				edge = o
			}
		}
		if !slices.Contains(e.Sources, o.Source) {
			e.Sources = append(e.Sources, o.Source)
		}
		if e.Excluded == "" && o.Excluded != "" {
			e.Excluded = o.Excluded
		}
	}
	pick := func(f func(*domain.Observation) string, order ...*domain.Observation) string {
		for _, o := range order {
			if o != nil && f(o) != "" {
				return f(o)
			}
		}
		return ""
	}
	primary := &obs[0]
	e.ProjectID = pick(func(o *domain.Observation) string { return o.ProjectID }, origin, edge, primary)
	e.Service = pick(func(o *domain.Observation) string { return o.Service }, origin, primary)
	e.Host = pick(func(o *domain.Observation) string { return o.Host }, edge, origin, primary)
	e.Method = pick(func(o *domain.Observation) string { return o.Method }, origin, edge, primary)
	e.Path = pick(func(o *domain.Observation) string { return o.Path }, origin, edge, primary)
	e.Route = pick(func(o *domain.Observation) string { return o.Route }, origin)
	e.ContentType = pick(func(o *domain.Observation) string { return o.ContentType }, origin, edge)
	e.Referrer = pick(func(o *domain.Observation) string { return o.Referrer }, origin, edge, primary)
	e.RayID = pick(func(o *domain.Observation) string { return o.RayID }, edge, origin, primary)
	e.RequestID = pick(func(o *domain.Observation) string { return o.RequestID }, origin, primary)
	e.Outcome = pick(func(o *domain.Observation) string { return o.Outcome }, origin, primary)
	e.UAClass = pick(func(o *domain.Observation) string { return o.UAClass }, origin, edge, primary)
	e.UABrowser = pick(func(o *domain.Observation) string { return o.UABrowser }, origin, edge, primary)
	e.UAOS = pick(func(o *domain.Observation) string { return o.UAOS }, origin, edge, primary)
	e.Country = pick(func(o *domain.Observation) string { return o.Country }, edge, primary)
	if e.Referrer != "" {
		e.RefHost, e.RefPath, _ = domain.Referrer(e.Referrer)
	}
	if origin != nil {
		e.HasOrigin, e.OriginStatus, e.Duration, e.OriginBytes, e.Legacy = true, origin.Status, origin.DurationMS, origin.ResponseBytes, origin.Legacy
	}
	if edge != nil {
		e.HasEdge, e.EdgeStatus, e.EdgeBytes = true, edge.Status, edge.ResponseBytes
	}
	e.Status = e.EdgeStatus
	if e.Status == nil {
		e.Status = e.OriginStatus
	}
	if e.Status == nil {
		e.Status = primary.Status
	}
	if e.HasOrigin && e.HasEdge {
		e.Merge = "merged"
	}
	e.SecAction, e.SecSource, e.RuleID = primary.SecurityAction, primary.SecuritySource, primary.RuleID
	e.AuthAllowed, e.AuthApp, e.SampleInterval = primary.AuthAllowed, primary.AuthApp, primary.SampleInterval
	e.Sampled = primary.Kind == domain.KindSecurity
	e.Attrs = primary.Attrs

	// The best-trusted address decides the visitor; differing addresses are a kept conflict.
	var best domain.Observation
	for _, o := range obs {
		if !o.IP.IsValid() {
			continue
		}
		if best.IP.IsValid() && o.IP != best.IP {
			e.Conflict = true
		}
		if o.Trust > best.Trust {
			best = o
		}
	}
	e.Trust = best.Trust
	// An unverified address alone never makes a visitor; matching an edge address it adds nothing.
	if e.Excluded == "" && best.IP.IsValid() && best.Trust.Associable() {
		e.visitorIP = best.IP
		e.VisitorID = domain.VisitorID(p.Key, domain.EpochOf(e.Time), best.IP)
	}
	e.Class = p.Rules.Classify(domain.Facts{Kind: e.Kind, Method: e.Method, Path: e.Path, Status: e.Status,
		ContentType: e.ContentType, Legacy: e.Legacy && !e.HasEdge, Excluded: e.Excluded})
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
		ua_os, country, attrs, sources)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,
		$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52)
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
		country = EXCLUDED.country, attrs = EXCLUDED.attrs, sources = EXCLUDED.sources,
		session_id = CASE WHEN tide.events.visitor_id IS DISTINCT FROM EXCLUDED.visitor_id THEN NULL ELSE tide.events.session_id END`,
		e.ID, e.Seq, string(e.Kind), e.Time, ns(e.ProjectID), ns(e.Service), ns(e.Host), ns(e.Method), ns(e.Path),
		ns(e.Route), ns(e.EventName), ns(e.Action), e.Status, e.OriginStatus, e.EdgeStatus, e.Duration, ns(e.ContentType),
		e.OriginBytes, e.EdgeBytes, ns(e.Referrer), ns(e.RefHost), ns(e.RefPath), ns(e.RayID), ns(e.RequestID), e.HasOrigin,
		e.HasEdge, e.Merge, int16(e.Trust), e.Conflict, ns(e.VisitorID), ns(e.Excluded), e.Class.PageView,
		ns(e.Class.PageViewBasis), e.Class.Meaningful, e.Class.Background, e.Class.Static, e.Legacy, e.Sampled,
		nz(e.SampleInterval), ns(e.SecAction), ns(e.SecSource), ns(e.RuleID), e.AuthAllowed, ns(e.AuthApp), ns(e.RelatedID),
		ns(e.Outcome), ns(e.UAClass), ns(e.UABrowser), ns(e.UAOS), ns(e.Country), attrs, e.Sources)
	if err != nil {
		return fmt.Errorf("database: storing an event: %w", err)
	}
	return nil
}

func upsertVisitor(ctx context.Context, tx pgx.Tx, e event) error {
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
		e.VisitorID, domain.EpochOf(e.Time), e.Time, ns(e.UAClass), ns(e.UABrowser), ns(e.UAOS), ns(e.Country), e.visitorIP)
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
	project, referrer string
	pageView          bool
}

func (p *Processor) resessionVisitor(ctx context.Context, tx pgx.Tx, visitor string, changed time.Time) error {
	lo := time.Time{}
	hasEarlier := false
	err := tx.QueryRow(ctx, `SELECT started_at FROM tide.sessions WHERE visitor_id = $1 AND started_at < $2 ORDER BY started_at DESC LIMIT 1`,
		visitor, changed).Scan(&lo)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		lo = time.Unix(0, 0).UTC()
	case err != nil:
		return fmt.Errorf("database: finding where sessions change: %w", err)
	default:
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tide.sessions WHERE visitor_id = $1 AND started_at < $2`, visitor, lo).Scan(&n); err != nil {
			return fmt.Errorf("database: counting earlier sessions: %w", err)
		}
		hasEarlier = n > 0
	}
	if _, err := tx.Exec(ctx, `UPDATE tide.events SET session_id = NULL WHERE visitor_id = $1 AND occurred_at >= $2 AND session_id IS NOT NULL`, visitor, lo); err != nil {
		return fmt.Errorf("database: clearing sessions: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM tide.sessions WHERE visitor_id = $1 AND started_at >= $2`, visitor, lo); err != nil {
		return fmt.Errorf("database: clearing sessions: %w", err)
	}
	// A session that started before lo can't have ended after it, or lo would be inside it.
	rows, err := tx.Query(ctx, `SELECT id, seq, occurred_at, COALESCE(host, ''), COALESCE(path, ''), COALESCE(referrer_host, ''),
		COALESCE(referrer_path, ''), COALESCE(project_id, ''), COALESCE(referrer, ''), is_page_view
		FROM tide.events WHERE visitor_id = $1 AND meaningful AND occurred_at >= $2 ORDER BY occurred_at, seq`, visitor, lo)
	if err != nil {
		return fmt.Errorf("database: reading a visitor's events: %w", err)
	}
	evs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (sessionRow, error) {
		var s sessionRow
		err := r.Scan(&s.ID, &s.Seq, &s.Time, &s.Host, &s.Path, &s.RefHost, &s.RefPath, &s.project, &s.referrer, &s.pageView)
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
	for i, group := range p.Sessions.Split(plain) {
		start, end := byID[group[0].ID], byID[group[len(group)-1].ID]
		// Entry and exit are the first and last page viewed; a session without one uses its first and last event.
		first, last := start, end
		for j := len(group) - 1; j >= 0; j-- {
			if e := byID[group[j].ID]; e.pageView {
				first = e
			}
		}
		for j := 0; j < len(group); j++ {
			if e := byID[group[j].ID]; e.pageView {
				last = e
			}
		}
		id := domain.SessionID(visitor, start.ID)
		ids := make([]string, len(group))
		for j, g := range group {
			ids[j] = g.ID
		}
		_, err := tx.Exec(ctx, `INSERT INTO tide.sessions (id, visitor_id, started_at, ended_at, events, page_views, entry_event_id,
			exit_event_id, entry_project, entry_host, entry_path, exit_project, exit_host, exit_path, referrer, referrer_host, is_returning)
			VALUES ($1, $2, $3, $4, 0, 0, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
			id, visitor, start.Time, end.Time, first.ID, last.ID, ns(first.project), ns(first.Host), ns(first.Path),
			ns(last.project), ns(last.Host), ns(last.Path), ns(first.referrer), ns(first.RefHost), hasEarlier || i > 0)
		if err != nil {
			return fmt.Errorf("database: storing a session: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE tide.events SET session_id = $1 WHERE id = ANY($2)`, id, ids); err != nil {
			return fmt.Errorf("database: assigning a session: %w", err)
		}
		// Context (assets, background requests, security actions) joins only inside the session's span.
		if _, err := tx.Exec(ctx, `UPDATE tide.events SET session_id = $1 WHERE visitor_id = $2 AND NOT meaningful
			AND session_id IS NULL AND occurred_at BETWEEN $3 AND $4`, id, visitor, start.Time, end.Time); err != nil {
			return fmt.Errorf("database: attaching context to a session: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE tide.sessions s SET events = c.n, page_views = c.pv, projects = c.projects
			FROM (SELECT count(*) AS n, count(*) FILTER (WHERE is_page_view) AS pv,
			             COALESCE(array_agg(DISTINCT project_id ORDER BY project_id) FILTER (WHERE project_id IS NOT NULL), '{}') AS projects
			      FROM tide.events WHERE session_id = $1) c WHERE s.id = $1`, id); err != nil {
			return fmt.Errorf("database: counting a session: %w", err)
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
