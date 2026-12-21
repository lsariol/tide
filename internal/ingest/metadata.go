package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/source/sonar"
)

// Names of the project metadata source, as health and status show it.
const (
	MetadataWorker    = "sonar"
	SourceSonar       = "sonar"
	MetadataPartition = "projects"
)

// reapplyBatch is how many stored requests one transaction derives again after a host changed.
const reapplyBatch = 1000

// queryer is a pool or a transaction.
type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// LoadHostOwners reads every hostname's owners, oldest first; hosts limits it, nil being all.
func LoadHostOwners(ctx context.Context, q queryer, hosts []string) (domain.HostOwners, error) {
	sql := `SELECT host, CASE WHEN since = '-infinity' THEN NULL ELSE since END, project_id, analytics FROM tide.host_owners`
	var args []any
	if hosts != nil {
		sql += ` WHERE host = ANY($1)`
		args = append(args, hosts)
	}
	// Qualified: the CASE column above is also named since, and sorts the first owner last.
	rows, err := q.Query(ctx, sql+` ORDER BY host, host_owners.since`, args...)
	if err != nil {
		return nil, fmt.Errorf("database: reading hostname owners: %w", err)
	}
	defer rows.Close()
	out := domain.HostOwners{}
	for rows.Next() {
		var h string
		var o domain.HostOwner
		if err := rows.Scan(&h, &o.Since, &o.Project, &o.Analytics); err != nil {
			return nil, fmt.Errorf("database: reading hostname owners: %w", err)
		}
		if o.Since != nil {
			t := o.Since.UTC()
			o.Since = &t
		}
		out[h] = append(out[h], o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: reading hostname owners: %w", err)
	}
	return out, nil
}

// MetadataResult is what one synchronization read and changed.
type MetadataResult struct {
	Services int      // services Sonar listed
	Hosts    int      // hostnames they gave
	Changed  []string // hostnames that are new or whose owner or policy changed
	Unlisted int      // hostnames Tide knows that Sonar no longer lists: they keep their last owner
	Warnings []string // labels Tide couldn't use, and hostnames two projects claim
}

// claim is one project's services naming a hostname, and the policies they give it.
type claim struct {
	audience, operational, unknown bool
}

// ApplyMetadata records Sonar's hostnames under their projects. A project is found through its
// compose name's alias, or made from it; a hostname keeps its history: a new owner holds it from
// this answer on, and an invalid policy label keeps the last known policy.
func ApplyMetadata(ctx context.Context, tx pgx.Tx, a sonar.Answer) (MetadataResult, error) {
	var res MetadataResult
	at := time.Now().UTC()
	if a.GeneratedAt != nil {
		at = a.GeneratedAt.UTC()
	}
	warn := func(format string, args ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(format, args...)) }
	claims := map[string]map[string]*claim{} // host → project ID → claim
	invalid := map[string]bool{}             // services with an invalid policy label
	for _, p := range a.Projects {
		var hosts []string
		for _, s := range p.Services {
			res.Services++
			name := p.Project + "/" + s.Service
			if s.PublicURL != nil {
				if h, ok := urlHost(*s.PublicURL); ok {
					hosts = append(hosts, h)
				} else {
					warn("%s: its public URL %q has no usable hostname", name, clip(*s.PublicURL))
				}
			}
			if s.HostAliases != nil {
				for _, raw := range *s.HostAliases {
					if h, ok := domain.HostName(raw); ok {
						hosts = append(hosts, h)
					} else {
						warn("%s: host alias %q isn't a hostname", name, clip(raw))
					}
				}
			}
			if len(hosts) == 0 {
				continue
			}
			id, err := projectFor(ctx, tx, p.Project)
			if err != nil {
				return res, err
			}
			if id == "" {
				warn("%s: %q can't be a project ID, so its hostnames are skipped", name, clip(p.Project))
				hosts = hosts[:0]
				continue
			}
			c := claim{}
			switch {
			case s.Analytics == nil:
				c.unknown, invalid[name] = true, true
			case strings.EqualFold(*s.Analytics, domain.AnalyticsOperational):
				c.operational = true
			case strings.EqualFold(*s.Analytics, domain.AnalyticsAudience):
				c.audience = true
			default:
				c.unknown, invalid[name] = true, true
			}
			for _, h := range hosts {
				if claims[h] == nil {
					claims[h] = map[string]*claim{}
				}
				if claims[h][id] == nil {
					claims[h][id] = &claim{}
				}
				x := claims[h][id]
				x.audience, x.operational, x.unknown = x.audience || c.audience, x.operational || c.operational, x.unknown || c.unknown
			}
			hosts = hosts[:0]
		}
	}
	for _, name := range sortedKeys(invalid) {
		warn("%s: label com.mobasity.analytics is invalid, so its hostnames keep their last known policy", name)
	}
	res.Hosts = len(claims)

	owners, err := LoadHostOwners(ctx, tx, nil)
	if err != nil {
		return res, err
	}
	for h := range owners {
		if claims[h] == nil {
			res.Unlisted++
		}
	}
	for _, host := range sortedKeys(claims) {
		byProject := claims[host]
		projects := sortedKeys(byProject)
		list := owners[host]
		var cur *domain.HostOwner
		if len(list) > 0 {
			cur = &list[len(list)-1]
		}
		pick := projects[0]
		if len(projects) > 1 {
			switch {
			case cur != nil:
				pick = cur.Project
				warn("hostname %s is claimed by projects %s; it stays with %s until the others' labels drop it", host, strings.Join(projects, ", "), cur.Project)
				if !slices.Contains(projects, cur.Project) {
					continue
				}
			default:
				warn("hostname %s is claimed by projects %s; it's left without a project until only one claims it", host, strings.Join(projects, ", "))
				continue
			}
		}
		c := byProject[pick]
		policy := ""
		switch {
		case c.operational:
			policy = domain.AnalyticsOperational
		case c.audience:
			policy = domain.AnalyticsAudience
		}
		var from *time.Time
		switch {
		case cur == nil:
			if policy == "" {
				// A label was written and is wrong: never count the host as audience on a guess.
				policy = domain.AnalyticsOperational
				warn("hostname %s is new and its project's analytics label is invalid: it's operational-only until the label is fixed", host)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tide.host_owners (host, since, project_id, analytics, origin, last_seen_at)
				VALUES ($1, '-infinity', $2, $3, 'sonar', $4)`, host, pick, policy, at); err != nil {
				return res, fmt.Errorf("database: saving hostname %s: %w", host, err)
			}
			from = &time.Time{} // from the start
		case cur.Project == pick:
			changed := policy != "" && policy != cur.Analytics
			if !changed {
				policy = cur.Analytics
			}
			if _, err := tx.Exec(ctx, `UPDATE tide.host_owners SET analytics = $3, last_seen_at = $4
				WHERE host = $1 AND since = COALESCE($2, '-infinity'::timestamptz)`, host, cur.Since, policy, at); err != nil {
				return res, fmt.Errorf("database: saving hostname %s: %w", host, err)
			}
			if changed {
				from = &time.Time{}
				if cur.Since != nil {
					from = cur.Since
				}
			}
		default:
			if policy == "" {
				policy = cur.Analytics
			}
			since := at
			if cur.Since != nil && !since.After(*cur.Since) {
				since = cur.Since.Add(time.Second) // a clock behind the last change still orders after it
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tide.host_owners (host, since, project_id, analytics, origin, last_seen_at)
				VALUES ($1, $2, $3, $4, 'sonar', $5)`, host, since, pick, policy, at); err != nil {
				return res, fmt.Errorf("database: saving hostname %s: %w", host, err)
			}
			from = &since
		}
		if from == nil {
			continue
		}
		res.Changed = append(res.Changed, host)
		var fromTS any = *from
		if from.IsZero() {
			fromTS = "-infinity"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tide.host_reapply (host, from_ts) VALUES ($1, $2::timestamptz)
			ON CONFLICT (host) DO UPDATE SET from_ts = LEAST(tide.host_reapply.from_ts, EXCLUDED.from_ts), after_id = 0`, host, fromTS); err != nil {
			return res, fmt.Errorf("database: queueing hostname %s: %w", host, err)
		}
	}
	return res, nil
}

// projectFor is the project a compose project belongs to: through its alias, or a new project named
// after it. Empty when the name makes no ID.
func projectFor(ctx context.Context, tx pgx.Tx, compose string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT project_id FROM tide.project_aliases WHERE alias = $1`, compose).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("database: resolving project %s: %w", compose, err)
	}
	if id = projectID(compose); id == "" {
		return "", nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tide.projects (id, name, origin) VALUES ($1, $2, 'sonar') ON CONFLICT DO NOTHING`, id, compose); err != nil {
		return "", fmt.Errorf("database: adding project %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tide.project_aliases (alias, project_id, origin) VALUES ($1, $2, 'sonar') ON CONFLICT DO NOTHING`, compose, id); err != nil {
		return "", fmt.Errorf("database: adding project %s's alias: %w", id, err)
	}
	return id, nil
}

// projectID is the ID a compose project name makes: lowercase letters, digits and -, at most 63.
func projectID(name string) string {
	id := strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(id) > 63 {
		id = strings.TrimRight(id[:63], "-")
	}
	return id
}

// urlHost is a public URL's hostname, when it's an http(s) URL with one.
func urlHost(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", false
	}
	return domain.HostName(u.Hostname())
}

// clip quotes at most 80 characters of a value, as Sonar does.
func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ReapplyHosts derives again up to limit stored requests of the next hostname whose owner or policy
// changed, from when it changed; false once none is left.
func (p *Processor) ReapplyHosts(ctx context.Context, tx pgx.Tx, limit int) (bool, int, error) {
	var host string
	var after int64
	err := tx.QueryRow(ctx, `SELECT host, after_id FROM tide.host_reapply ORDER BY host LIMIT 1 FOR UPDATE`).Scan(&host, &after)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("database: reading the hostnames to apply again: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+obsColumns+` FROM tide.observations o
		LEFT JOIN tide.observation_ips i ON i.observation_id = o.id
		WHERE o.host IN ($1, 'www.' || $1) AND o.id > $2
		  AND o.observed_at >= (SELECT from_ts FROM tide.host_reapply WHERE host = $1)
		ORDER BY o.id LIMIT $3`, host, after, limit)
	if err != nil {
		return false, 0, fmt.Errorf("database: reading %s's requests: %w", host, err)
	}
	obs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.Observation, error) { return scanObservation(r) })
	if err != nil {
		return false, 0, fmt.Errorf("database: reading %s's requests: %w", host, err)
	}
	if err := p.Reprocess(ctx, tx, obs); err != nil {
		return false, 0, err
	}
	if len(obs) < limit {
		_, err = tx.Exec(ctx, `DELETE FROM tide.host_reapply WHERE host = $1`, host)
	} else {
		_, err = tx.Exec(ctx, `UPDATE tide.host_reapply SET after_id = $2 WHERE host = $1`, host, obs[len(obs)-1].ID)
	}
	if err != nil {
		return false, 0, fmt.Errorf("database: noting %s's progress: %w", host, err)
	}
	return true, len(obs), nil
}

// RunMetadata reads Sonar's project metadata every poll interval. Nothing waits on it: a failing or
// stale Sonar leaves the hostnames as they were last read.
func (r *Runner) RunMetadata(ctx context.Context, c *sonar.Client) error {
	every := r.Cfg.Sonar.PollInterval
	return r.loop(ctx, MetadataWorker, SourceSonar, MetadataPartition, min(30*time.Second, every), every, func(ctx context.Context) (time.Duration, error) {
		if _, err := LoadState(ctx, r.Store.Write, SourceSonar, MetadataPartition); err != nil {
			return 0, err
		}
		// What an earlier change left to apply goes first, so a failing Sonar never holds it up.
		if err := r.reapply(ctx); err != nil {
			return 0, err
		}
		fctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		a, err := c.Projects(fctx)
		cancel()
		if err != nil {
			return 0, err
		}
		began := time.Now()
		var res MetadataResult
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			var err error
			if res, err = ApplyMetadata(ctx, tx, a); err != nil {
				return err
			}
			if len(res.Changed) > 0 {
				if _, err := RefreshEdge(ctx, tx, r.Proc.Rules, res.Changed); err != nil {
					return err
				}
			}
			at := a.GeneratedAt.UTC()
			return SaveProgress(ctx, tx, SourceSonar, MetadataPartition, Progress{Received: int64(res.Services), Accepted: int64(res.Hosts),
				Position: &at, CaughtUp: &at, WindowEnd: &at, Coverage: "loaded", Dur: time.Since(began).Milliseconds()})
		})
		if err != nil {
			return 0, err
		}
		if len(res.Changed) > 0 {
			r.Log.Info("project hostnames changed", "component", "ingest", "source", MetadataWorker, "hosts", res.Changed)
		}
		if err := r.reapply(ctx); err != nil {
			return 0, err
		}
		r.succeeded(MetadataWorker, Progress{Received: int64(res.Services), Accepted: int64(res.Hosts), Dur: time.Since(began).Milliseconds()}, false)
		r.Health.Update(MetadataWorker, func(s *health.Source) {
			s.Warnings = res.Warnings
			if res.Unlisted > 0 {
				s.Note = fmt.Sprintf("%d hostnames Sonar no longer lists keep their last project", res.Unlisted)
			}
		})
		return every, nil
	})
}

// reapply derives again the stored requests of every hostname whose owner or policy changed.
func (r *Runner) reapply(ctx context.Context) error {
	total := 0
	for ctx.Err() == nil {
		var more bool
		var n int
		err := r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			var err error
			more, n, err = r.Proc.ReapplyHosts(ctx, tx, reapplyBatch)
			return err
		})
		if err != nil {
			return err
		}
		total += n
		if !more {
			break
		}
	}
	if total > 0 {
		r.Log.Info("requests derived again for changed hostnames", "component", "ingest", "source", MetadataWorker, "requests", total)
	}
	return nil
}
