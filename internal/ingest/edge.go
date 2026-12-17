package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/source/cloudflare"
)

// edgeRow is one stored group of edge estimates, after classifying its User-Agent.
type edgeRow struct {
	hour                     time.Time
	host, path, cache, class string
	token, agent, category   string
	status                   int
	exclusion                string // why the row is left out, or empty
	pathless                 bool
	requests, bytes          int64
	weightedSample           float64 // sample interval × requests, for the mean
	projectID                string
}

// edgeNote is a stretch read with less detail than asked for.
type edgeNote struct {
	from, to time.Time
	kind     string
}

// RunEdge polls one zone's hourly request estimates. Each read replaces the hours it covers,
// so the newest, partial hour and late data are filled in by the next read.
func (r *Runner) RunEdge(ctx context.Context, api *cloudflare.API, zone config.Zone) error {
	cfg := r.Cfg.Cloudflare.Edge
	name := domain.SourceEdge + ":" + zone.Tag
	return r.loop(ctx, name, domain.SourceEdge, zone.Tag, 5*time.Second, 5*time.Minute, func(ctx context.Context) (time.Duration, error) {
		st, err := LoadState(ctx, r.Store.Write, domain.SourceEdge, zone.Tag)
		if err != nil {
			return 0, err
		}
		start, end := r.edgeWindow(st)
		if !end.After(start) {
			return cfg.PollInterval, nil
		}
		var notes []edgeNote
		groups, err := r.fetchEdge(ctx, api, zone.Tag, start, end, &notes)
		if err != nil {
			if cloudflare.Inaccessible(err) {
				r.Health.Update(name, func(s *health.Source) { s.Note = "inaccessible with this token or plan: not zero traffic" })
			}
			if rl := (*cloudflare.RateLimited)(nil); errors.As(err, &rl) {
				return 0, &errRetryAfter{err: err, wait: rl.RetryAfter}
			}
			return 0, err
		}
		began := time.Now()
		behind := r.Now().Sub(end) > time.Minute
		p := r.windowProgress(st, start, end, behind, Progress{Received: int64(len(groups)), Coverage: "estimated"})
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			n, err := StoreEdge(ctx, tx, r.Cfg, r.Proc.Rules, zone.Tag, start, end, groups)
			if err != nil {
				return err
			}
			p.Accepted = n
			for _, g := range notes {
				detail := "an hour had more groups than the limit with paths, so it was read without them"
				if g.kind == "truncated" {
					detail = "an hour had more groups than the limit even without paths; the smallest groups weren't read"
				}
				from, to := g.from, g.to
				if err := SaveGap(ctx, tx, Gap{Source: domain.SourceEdge, Partition: zone.Tag, Kind: g.kind, From: &from, To: &to, Detail: detail}); err != nil {
					return err
				}
			}
			for _, g := range groups {
				if p.Newest.Before(g.Hour) {
					p.Newest = g.Hour
				}
			}
			p.Dur = time.Since(began).Milliseconds()
			return SaveProgress(ctx, tx, domain.SourceEdge, zone.Tag, p)
		})
		if err != nil {
			return 0, err
		}
		r.succeeded(name, p, behind)
		if r.quotaNear(name) {
			return cfg.PollInterval, nil
		}
		if behind {
			return 0, nil
		}
		return cfg.PollInterval, nil
	})
}

// StoreEdge replaces a zone's hours in [from, to) with the groups read for them, classified and
// without their User-Agent strings; it returns the rows stored.
func StoreEdge(ctx context.Context, tx pgx.Tx, cfg *config.File, rules domain.Rules, zone string, from, to time.Time, groups []cloudflare.EdgeGroup) (int64, error) {
	hosts, err := hostProjects(ctx, tx, cfg)
	if err != nil {
		return 0, err
	}
	rows := edgeRows(rules, groups, hosts)
	if _, err := tx.Exec(ctx, `DELETE FROM tide.edge_traffic WHERE zone = $1 AND hour >= $2 AND hour < $3`, zone, from, to); err != nil {
		return 0, fmt.Errorf("database: replacing edge hours: %w", err)
	}
	n, err := tx.CopyFrom(ctx, pgx.Identifier{"tide", "edge_traffic"},
		[]string{"zone", "hour", "host", "project_id", "path", "status", "cache_status", "ua_class", "ua_token", "agent_id",
			"agent_category", "excluded", "exclusion", "requests", "bytes", "sample_interval"},
		pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
			e := rows[i]
			var path any
			if !e.pathless {
				path = e.path
			}
			sample := float32(1)
			if e.requests > 0 && e.weightedSample > 0 {
				sample = float32(e.weightedSample / float64(e.requests))
			}
			return []any{zone, e.hour, e.host, ns(e.projectID), path, int16(e.status), e.cache, e.class, ns(e.token),
				ns(e.agent), ns(e.category), e.exclusion != "", ns(e.exclusion), e.requests, e.bytes, sample}, nil
		}))
	if err != nil {
		return 0, fmt.Errorf("database: storing edge estimates: %w", err)
	}
	return n, nil
}

// edgeWindow is the next read: whole hours from where the last ended (or the overlap before now,
// whichever is earlier), at most window long, up to now.
func (r *Runner) edgeWindow(st State) (time.Time, time.Time) {
	cfg := r.Cfg.Cloudflare.Edge
	now := r.Now().UTC().Truncate(time.Minute)
	var start time.Time
	if st.WindowEnd == nil {
		start = now.Add(-cfg.Lookback)
		if !r.Cfg.Start.IsZero() && r.Cfg.Start.After(start) {
			start = r.Cfg.Start
		}
	} else {
		start = minTime(*st.WindowEnd, now.Add(-cfg.Overlap))
	}
	start = start.UTC().Truncate(time.Hour)
	end := now
	if end.Sub(start) > cfg.Window {
		end = start.Add(cfg.Window).Truncate(time.Hour)
	}
	return start, end
}

// fetchEdge reads [from, to), halving it while the answer is full; a full single hour is read
// again without paths, and noted.
func (r *Runner) fetchEdge(ctx context.Context, api *cloudflare.API, zone string, from, to time.Time, notes *[]edgeNote) ([]cloudflare.EdgeGroup, error) {
	limit := r.Cfg.Cloudflare.Edge.Limit
	if err := r.pace(ctx); err != nil {
		return nil, err
	}
	groups, err := api.EdgeTraffic(ctx, zone, from, to, limit, true)
	if err != nil || len(groups) < limit {
		return groups, err
	}
	if to.Sub(from) > time.Hour {
		mid := from.Add(to.Sub(from) / 2).Truncate(time.Hour)
		if !mid.After(from) {
			mid = from.Add(time.Hour)
		}
		a, err := r.fetchEdge(ctx, api, zone, from, mid, notes)
		if err != nil {
			return nil, err
		}
		b, err := r.fetchEdge(ctx, api, zone, mid, to, notes)
		if err != nil {
			return nil, err
		}
		return append(a, b...), nil
	}
	if err := r.pace(ctx); err != nil {
		return nil, err
	}
	groups, err = api.EdgeTraffic(ctx, zone, from, to, limit, false)
	if err != nil {
		return nil, err
	}
	kind := "paths_dropped"
	if len(groups) >= limit {
		kind = "truncated"
	}
	*notes = append(*notes, edgeNote{from: from, to: to, kind: kind})
	for i := range groups {
		groups[i].Path = "\x00" // read without paths
	}
	return groups, nil
}

// edgeRows classifies each group's User-Agent, drops the string, and adds up groups that end up alike.
func edgeRows(rules domain.Rules, groups []cloudflare.EdgeGroup, hosts map[string]string) []edgeRow {
	type key struct {
		hour                                        time.Time
		host, path, cache, class, token, agent, cat string
		exclusion                                   string
		status                                      int
		pathless                                    bool
	}
	idx := map[key]int{}
	var rows []edgeRow
	for _, g := range groups {
		c := domain.ParseUserAgent(g.UserAgent)
		var agent, cat string
		if c.Class == domain.ClassAutomated {
			a, category := domain.Identify(c.Token)
			cat = category
			if a != nil {
				agent = a.ID
			}
		}
		pathless := g.Path == "\x00"
		path := ""
		if !pathless {
			path = domain.SanitizePath(g.Path)
			if path == "" {
				path = "/"
			}
		}
		host := domain.CleanHost(g.Host)
		// The edge has no addresses, so only the User-Agent, path and host rules apply.
		exclusion := rules.Exclusion(netip.Addr{}, g.UserAgent, path, false)
		if exclusion == "" && rules.HostExcluded(host) {
			exclusion = "host"
		}
		k := key{hour: g.Hour.UTC(), host: host, path: path, cache: strings.ToLower(g.CacheStatus), class: c.Class, token: c.Token,
			agent: agent, cat: cat, status: g.Status, pathless: pathless, exclusion: exclusion}
		sample := g.SampleInterval
		if sample <= 0 {
			sample = 1
		}
		i, ok := idx[k]
		if !ok {
			i = len(rows)
			idx[k] = i
			rows = append(rows, edgeRow{hour: k.hour, host: host, path: path, cache: k.cache, class: c.Class, token: c.Token,
				agent: agent, category: cat, status: g.Status, exclusion: exclusion, pathless: pathless, projectID: domain.HostProject(hosts, host)})
		}
		rows[i].requests += g.Count
		rows[i].bytes += g.Bytes
		rows[i].weightedSample += sample * float64(g.Count)
	}
	return rows
}

// hostProjects maps every known host to its project, the settings file first.
func hostProjects(ctx context.Context, tx pgx.Tx, cfg *config.File) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT host, project_id FROM tide.project_hosts WHERE NOT conflict`)
	if err != nil {
		return nil, fmt.Errorf("database: reading project hosts: %w", err)
	}
	out := map[string]string{}
	for rows.Next() {
		var h, p string
		if err := rows.Scan(&h, &p); err != nil {
			rows.Close()
			return nil, fmt.Errorf("database: reading project hosts: %w", err)
		}
		out[h] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: reading project hosts: %w", err)
	}
	for h, p := range cfg.HostProject {
		out[h] = p
	}
	return out, nil
}

// RefreshEdge applies the settings file's hosts to stored edge rows: their project, and the host
// exclusions. Rows excluded before reasons were kept get theirs: the path rule if it matches, the
// User-Agent rule otherwise, the only two that applied. Imported hours get their hosts' projects
// too, and are otherwise kept as imported. It returns the rows changed.
func RefreshEdge(ctx context.Context, tx pgx.Tx, cfg *config.File, rules domain.Rules) (int64, error) {
	hostMap, err := hostProjects(ctx, tx, cfg)
	if err != nil {
		return 0, err
	}
	var changed int64
	exec := func(q string, args ...any) error {
		tag, err := tx.Exec(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("database: updating edge rows: %w", err)
		}
		changed += tag.RowsAffected()
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT host FROM tide.edge_history`)
	if err != nil {
		return 0, fmt.Errorf("database: reading imported hosts: %w", err)
	}
	hosts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("database: reading imported hosts: %w", err)
	}
	for _, h := range hosts {
		if err := exec(`UPDATE tide.edge_history SET project_id = $2 WHERE host = $1 AND project_id IS DISTINCT FROM $2`,
			h, ns(domain.HostProject(hostMap, h))); err != nil {
			return 0, err
		}
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT host FROM tide.edge_traffic`)
	if err != nil {
		return 0, fmt.Errorf("database: reading edge hosts: %w", err)
	}
	hosts, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("database: reading edge hosts: %w", err)
	}
	for _, h := range hosts {
		if err := exec(`UPDATE tide.edge_traffic SET project_id = $2 WHERE host = $1 AND project_id IS DISTINCT FROM $2`,
			h, ns(domain.HostProject(hostMap, h))); err != nil {
			return 0, err
		}
		if rules.HostExcluded(h) {
			err = exec(`UPDATE tide.edge_traffic SET excluded = true, exclusion = 'host' WHERE host = $1 AND NOT excluded`, h)
		} else {
			err = exec(`UPDATE tide.edge_traffic SET excluded = false, exclusion = NULL WHERE host = $1 AND exclusion = 'host'`, h)
		}
		if err != nil {
			return 0, err
		}
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT COALESCE(path, '') FROM tide.edge_traffic WHERE excluded AND exclusion IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("database: reading edge paths: %w", err)
	}
	paths, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("database: reading edge paths: %w", err)
	}
	for _, p := range paths {
		reason := "user_agent"
		if p != "" && rules.PathExcluded(p) {
			reason = "path"
		}
		if err := exec(`UPDATE tide.edge_traffic SET exclusion = $2 WHERE excluded AND exclusion IS NULL AND COALESCE(path, '') = $1`, p, reason); err != nil {
			return 0, err
		}
	}
	return changed, nil
}
