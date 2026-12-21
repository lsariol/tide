// Package maintenance is Tide's upkeep: storage samples and size warnings, rebuilds
// from stored observations, and the restricted deletion of one address's data.
package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/store"
)

// GB is a decimal gigabyte, as the thresholds are written.
const GB = 1e9

// Categories are the tables storage reports group sizes by.
var Categories = []string{"observations", "observation_ips", "events", "sessions", "visitors", "visitor_ips", "edge_traffic", "edge_history", "gaps", "storage_samples", "access_audit"}

// Sample is one storage measurement.
type Sample struct {
	At            time.Time        `json:"sampled_at"`
	DatabaseBytes int64            `json:"database_bytes"`
	Categories    map[string]int64 `json:"categories"`
	Rows          map[string]int64 `json:"estimated_rows"`
}

// TakeSample measures the database, including indexes, and stores one sample per hour.
func TakeSample(ctx context.Context, st *store.Store, now time.Time) (Sample, error) {
	s := Sample{At: now.UTC().Truncate(time.Hour), Categories: map[string]int64{}, Rows: map[string]int64{}}
	if err := st.Write.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&s.DatabaseBytes); err != nil {
		return s, fmt.Errorf("database: measuring the database: %w", err)
	}
	rows, err := st.Write.Query(ctx, `SELECT c.relname, pg_total_relation_size(c.oid), GREATEST(c.reltuples, 0)::bigint
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tide' AND c.relkind = 'r'`)
	if err != nil {
		return s, fmt.Errorf("database: measuring tables: %w", err)
	}
	defer rows.Close()
	known := map[string]bool{}
	for _, c := range Categories {
		known[c] = true
	}
	for rows.Next() {
		var name string
		var size, n int64
		if err := rows.Scan(&name, &size, &n); err != nil {
			return s, err
		}
		if !known[name] {
			name = "other"
		}
		s.Categories[name] += size
		s.Rows[name] += n
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	cats, _ := json.Marshal(s.Categories)
	counts, _ := json.Marshal(s.Rows)
	_, err = st.Write.Exec(ctx, `INSERT INTO tide.storage_samples (sampled_at, database_bytes, categories, counts) VALUES ($1, $2, $3, $4)
		ON CONFLICT (sampled_at) DO UPDATE SET database_bytes = EXCLUDED.database_bytes, categories = EXCLUDED.categories, counts = EXCLUDED.counts`,
		s.At, s.DatabaseBytes, cats, counts)
	if err != nil {
		return s, fmt.Errorf("database: storing a storage sample: %w", err)
	}
	return s, nil
}

// Warning is the size level, with how often it may repeat.
func Warning(cfg config.Storage, bytes int64) (level string, every time.Duration) {
	switch {
	case float64(bytes) >= cfg.UrgentGB*GB:
		return "urgent", time.Hour
	case float64(bytes) >= cfg.WarnGB*GB:
		return "warning", 24 * time.Hour
	}
	return "", 0
}

// WarnIfLarge writes the size warning to stdout when due. The last warning's time is in the
// database, so a restart doesn't repeat it; reaching the urgent level warns at once.
func WarnIfLarge(ctx context.Context, st *store.Store, cfg config.Storage, out *slog.Logger, bytes int64, now time.Time) (bool, error) {
	level, every := Warning(cfg, bytes)
	if level == "" {
		return false, nil
	}
	warned := false
	err := pgx.BeginTxFunc(ctx, st.Write, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var last time.Time
		var lastLevel string
		err := tx.QueryRow(ctx, `SELECT level, last_warned_at FROM tide.warning_state WHERE kind = 'database_size' FOR UPDATE`).Scan(&lastLevel, &last)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && lastLevel == level && now.Sub(last) < every {
			return nil
		}
		growth, err := growthPerDay(ctx, tx, now)
		if err != nil {
			return err
		}
		threshold := cfg.WarnGB
		if level == "urgent" {
			threshold = cfg.UrgentGB
		}
		args := []any{"component", "storage", "level_name", level, "database_gb", round(float64(bytes) / GB),
			"threshold_gb", threshold, "repeats_every", every.String()}
		if growth != nil {
			args = append(args, "growth_gb_per_day", round(*growth/GB))
		}
		// The urgent level needs someone to free space or raise the limit; the daily one is a heads-up.
		if level == "urgent" {
			out.Error("database size above threshold", args...)
		} else {
			out.Warn("database size above threshold", args...)
		}
		warned = true
		_, err = tx.Exec(ctx, `INSERT INTO tide.warning_state (kind, level, last_warned_at) VALUES ('database_size', $1, $2)
			ON CONFLICT (kind) DO UPDATE SET level = EXCLUDED.level, last_warned_at = EXCLUDED.last_warned_at`, level, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("database: the size warning: %w", err)
	}
	return warned, nil
}

// growthPerDay is the size change over the last day of samples, or nil without enough of them.
func growthPerDay(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, now time.Time) (*float64, error) {
	var first, last *int64
	var firstAt, lastAt *time.Time
	err := q.QueryRow(ctx, `SELECT (SELECT database_bytes FROM tide.storage_samples WHERE sampled_at >= $1 ORDER BY sampled_at LIMIT 1),
		(SELECT sampled_at FROM tide.storage_samples WHERE sampled_at >= $1 ORDER BY sampled_at LIMIT 1),
		(SELECT database_bytes FROM tide.storage_samples ORDER BY sampled_at DESC LIMIT 1),
		(SELECT sampled_at FROM tide.storage_samples ORDER BY sampled_at DESC LIMIT 1)`, now.Add(-30*24*time.Hour)).Scan(&first, &firstAt, &last, &lastAt)
	if err != nil {
		return nil, err
	}
	if first == nil || last == nil || lastAt.Sub(*firstAt) < 23*time.Hour {
		return nil, nil
	}
	g := float64(*last-*first) / lastAt.Sub(*firstAt).Hours() * 24
	return &g, nil
}

func round(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }

// RebuildReport compares derived data before and after a rebuild.
type RebuildReport struct {
	Mode            string `json:"mode"`
	Observations    int64  `json:"observations"`
	EventsBefore    int64  `json:"events_before"`
	EventsAfter     int64  `json:"events_after"`
	EventsAdded     int64  `json:"events_added"`
	EventsRemoved   int64  `json:"events_removed"`
	EventsChanged   int64  `json:"events_changed"`
	VisitorsBefore  int64  `json:"visitors_before"`
	VisitorsAfter   int64  `json:"visitors_after"`
	SessionsBefore  int64  `json:"sessions_before"`
	SessionsAfter   int64  `json:"sessions_after"`
	SessionsAdded   int64  `json:"sessions_added"`
	SessionsRemoved int64  `json:"sessions_removed"`
	EdgeRowsChanged int64  `json:"edge_rows_changed"`
	DurationMS      int64  `json:"duration_ms"`
}

// errDryRun rolls a dry run back.
var errDryRun = errors.New("dry run")

// Rebuild derives every event, visitor and session again from the stored observations, under the
// maintenance lock, without fetching anything or moving any source's position. A dry run rolls back.
func Rebuild(ctx context.Context, st *store.Store, proc *ingest.Processor, apply bool) (RebuildReport, error) {
	r := RebuildReport{Mode: "dry-run"}
	if apply {
		r.Mode = "apply"
	}
	began := time.Now()
	err := st.InMaintenance(ctx, func(tx pgx.Tx) error {
		for _, q := range []string{
			`CREATE TEMP TABLE before_events ON COMMIT DROP AS SELECT id, visitor_id, session_id, kind, is_page_view, meaningful, excluded, project_id, ua_class, agent_id, agent_verification, referrer_service FROM tide.events`,
			`CREATE TEMP TABLE before_sessions ON COMMIT DROP AS SELECT id, started_at, ended_at, events FROM tide.sessions`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return fmt.Errorf("database: snapshotting before the rebuild: %w", err)
			}
		}
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM before_events), (SELECT count(*) FROM tide.visitors), (SELECT count(*) FROM before_sessions)`).
			Scan(&r.EventsBefore, &r.VisitorsBefore, &r.SessionsBefore); err != nil {
			return err
		}
		// A rebuild applies the stored project aliases and hostname owners, and the address lists last loaded.
		if err := proc.LoadRanges(ctx, tx); err != nil {
			return err
		}
		// Every request is derived again, so hostnames waiting to be applied again are done too.
		for _, q := range []string{`DELETE FROM tide.sessions`, `DELETE FROM tide.visitor_ips`, `DELETE FROM tide.visitors`,
			`DELETE FROM tide.events`, `UPDATE tide.observations SET event_id = NULL, project_id = NULL`, `DELETE FROM tide.host_reapply`} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return fmt.Errorf("database: clearing derived data: %w", err)
			}
		}
		var after int64
		for {
			obs, err := ingest.ReadObservations(ctx, tx, after, 1000)
			if err != nil {
				return err
			}
			if len(obs) == 0 {
				break
			}
			if err := proc.Reprocess(ctx, tx, obs); err != nil {
				return err
			}
			r.Observations += int64(len(obs))
			after = obs[len(obs)-1].ID
		}
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM tide.events), (SELECT count(*) FROM tide.visitors), (SELECT count(*) FROM tide.sessions),
			(SELECT count(*) FROM tide.events e WHERE NOT EXISTS (SELECT 1 FROM before_events b WHERE b.id = e.id)),
			(SELECT count(*) FROM before_events b WHERE NOT EXISTS (SELECT 1 FROM tide.events e WHERE e.id = b.id)),
			(SELECT count(*) FROM tide.events e JOIN before_events b ON b.id = e.id WHERE
				(e.visitor_id, e.session_id, e.kind, e.is_page_view, e.meaningful, e.excluded, e.project_id, e.ua_class, e.agent_id,
				 e.agent_verification, e.referrer_service) IS DISTINCT FROM
				(b.visitor_id, b.session_id, b.kind, b.is_page_view, b.meaningful, b.excluded, b.project_id, b.ua_class, b.agent_id,
				 b.agent_verification, b.referrer_service)),
			(SELECT count(*) FROM tide.sessions s WHERE NOT EXISTS (SELECT 1 FROM before_sessions b WHERE b.id = s.id
				AND b.started_at = s.started_at AND b.ended_at = s.ended_at AND b.events = s.events)),
			(SELECT count(*) FROM before_sessions b WHERE NOT EXISTS (SELECT 1 FROM tide.sessions s WHERE b.id = s.id
				AND b.started_at = s.started_at AND b.ended_at = s.ended_at AND b.events = s.events))`).
			Scan(&r.EventsAfter, &r.VisitorsAfter, &r.SessionsAfter, &r.EventsAdded, &r.EventsRemoved, &r.EventsChanged, &r.SessionsAdded, &r.SessionsRemoved)
		if err != nil {
			return fmt.Errorf("database: comparing the rebuild: %w", err)
		}
		if r.EdgeRowsChanged, err = ingest.RefreshEdge(ctx, tx, proc.Rules, nil); err != nil {
			return err
		}
		r.DurationMS = time.Since(began).Milliseconds()
		if !apply {
			return errDryRun
		}
		summary, _ := json.Marshal(r)
		_, err = tx.Exec(ctx, `INSERT INTO tide.maintenance_runs (kind, mode, started_at, finished_at, summary) VALUES ('rebuild', 'apply', $1, now(), $2)`, began, summary)
		return err
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return r, err
}

// ForgetReport is what deleting one address's data removes; it never contains the address.
type ForgetReport struct {
	Mode           string `json:"mode"`
	Observations   int64  `json:"observations"`
	Events         int64  `json:"events"`
	Visitors       int64  `json:"visitors"`
	Sessions       int64  `json:"sessions"`
	UnlinkedCustom int64  `json:"custom_events_unlinked"`
	VisitorsKept   int64  `json:"visitors_recomputed"`
}

// Forget deletes every observation with the address, the events they form, the visitors the
// address defined and their sessions, and records suppressions so replays never bring them back.
func Forget(ctx context.Context, st *store.Store, proc *ingest.Processor, key []byte, ip netip.Addr, apply bool) (ForgetReport, error) {
	r := ForgetReport{Mode: "dry-run"}
	if apply {
		r.Mode = "apply"
	}
	began := time.Now()
	err := st.InMaintenance(ctx, func(tx pgx.Tx) error {
		var obsIDs []int64
		rows, err := tx.Query(ctx, `SELECT observation_id FROM tide.observation_ips WHERE ip = $1`, ip)
		if err != nil {
			return fmt.Errorf("database: finding the address's observations: %w", err)
		}
		if obsIDs, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT DISTINCT event_id FROM tide.observations WHERE id = ANY($1) AND event_id IS NOT NULL`, obsIDs)
		if err != nil {
			return err
		}
		eventIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		// Whole events go: an event merged from this and another observation can't keep half its evidence.
		rows, err = tx.Query(ctx, `SELECT id, source || '|' || partition || '|' || external_key FROM tide.observations
			WHERE id = ANY($1) OR event_id = ANY($2)`, obsIDs, eventIDs)
		if err != nil {
			return err
		}
		type ref struct {
			id  int64
			key string
		}
		all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ref, error) {
			var x ref
			return x, r.Scan(&x.id, &x.key)
		})
		if err != nil {
			return err
		}
		affected := map[string]time.Time{}
		vrows, err := tx.Query(ctx, `SELECT visitor_id, min(occurred_at) FROM tide.events WHERE (id = ANY($1) OR related_event_id = ANY($1)) AND visitor_id IS NOT NULL GROUP BY visitor_id
			UNION SELECT visitor_id, first_seen FROM tide.visitor_ips WHERE ip = $2`, eventIDs, ip)
		if err != nil {
			return err
		}
		for vrows.Next() {
			var v string
			var t time.Time
			if err := vrows.Scan(&v, &t); err != nil {
				vrows.Close()
				return err
			}
			if cur, ok := affected[v]; !ok || t.Before(cur) {
				affected[v] = t
			}
		}
		vrows.Close()
		if err := vrows.Err(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tide.suppressions (kind, value, reason) VALUES ('ip', $1, 'deleted') ON CONFLICT DO NOTHING`,
			domain.SuppressionKey(key, ip)); err != nil {
			return fmt.Errorf("database: recording the suppression: %w", err)
		}
		for _, o := range all {
			if _, err := tx.Exec(ctx, `INSERT INTO tide.suppressions (kind, value, reason) VALUES ('observation', $1, 'deleted') ON CONFLICT DO NOTHING`, o.key); err != nil {
				return fmt.Errorf("database: recording the suppression: %w", err)
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE tide.events SET visitor_id = NULL, session_id = NULL, related_event_id = NULL WHERE related_event_id = ANY($1) AND NOT (id = ANY($1))`, eventIDs)
		if err != nil {
			return err
		}
		r.UnlinkedCustom = tag.RowsAffected()
		if tag, err = tx.Exec(ctx, `DELETE FROM tide.events WHERE id = ANY($1)`, eventIDs); err != nil {
			return err
		}
		r.Events = tag.RowsAffected()
		ids := make([]int64, len(all))
		for i, o := range all {
			ids[i] = o.id
		}
		if tag, err = tx.Exec(ctx, `DELETE FROM tide.observations WHERE id = ANY($1)`, ids); err != nil {
			return err
		}
		r.Observations = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `DELETE FROM tide.visitor_ips WHERE ip = $1`, ip); err != nil {
			return err
		}
		for v := range affected {
			var sessions int64
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM tide.sessions WHERE visitor_id = $1`, v).Scan(&sessions); err != nil {
				return err
			}
			var left bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tide.events WHERE visitor_id = $1)`, v).Scan(&left); err != nil {
				return err
			}
			if !left {
				if _, err := tx.Exec(ctx, `DELETE FROM tide.visitors WHERE id = $1`, v); err != nil {
					return err
				}
				r.Visitors++
				r.Sessions += sessions
				delete(affected, v)
				continue
			}
			affected[v] = time.Unix(0, 0)
			r.VisitorsKept++
		}
		if err := proc.Resession(ctx, tx, affected); err != nil {
			return err
		}
		if !apply {
			return errDryRun
		}
		summary, _ := json.Marshal(r)
		_, err = tx.Exec(ctx, `INSERT INTO tide.maintenance_runs (kind, mode, started_at, finished_at, summary) VALUES ('forget', 'apply', $1, now(), $2)`, began, summary)
		return err
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return r, err
}
