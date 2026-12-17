package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/ranges"
)

// historyPause spaces the history pass's pages, so the live feed and Blackbox keep priority.
const historyPause = 250 * time.Millisecond

// RunBlackboxHistory reads the feed once from its oldest line and classifies the requests stored
// before the current User-Agent rules by the User-Agent their line carried.
func (r *Runner) RunBlackboxHistory(ctx context.Context, c *blackbox.Client) error {
	cfg := r.Cfg.Blackbox
	return r.loop(ctx, HistoryWorker, domain.SourceBlackbox, "history", cfg.RetryMin, cfg.RetryMax, func(ctx context.Context) (time.Duration, error) {
		st, err := LoadState(ctx, r.Store.Write, domain.SourceBlackbox, "history")
		if err != nil {
			return 0, err
		}
		if st.BackfillDone {
			r.Health.Update(HistoryWorker, func(s *health.Source) { s.State, s.Note = "running", "history pass complete" })
			return 24 * time.Hour, nil
		}
		page, err := c.Feed(ctx, st.Cursor, cfg.Batch)
		if blackbox.IsCode(err, blackbox.CodeEpochMismatch) || blackbox.IsCode(err, blackbox.CodeInvalidCursor) {
			// Blackbox started again: read from its oldest line again; what's classified stays classified.
			err := r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
				return SaveProgress(ctx, tx, domain.SourceBlackbox, "history", Progress{SetCursor: true, Cursor: ""})
			})
			return 0, err
		}
		if err != nil {
			return 0, err
		}
		began := time.Now()
		p := Progress{Received: int64(len(page.Records)), Cursor: page.NextCursor, SetCursor: true, Epoch: page.Coverage.Epoch}
		obs := make([]domain.Observation, 0, len(page.Records))
		for _, rec := range page.Records {
			o, v, _ := r.Norm.Blackbox(rec, page.Coverage.Epoch)
			if v == Accepted && o.Kind == domain.KindHTTP && !o.Legacy {
				obs = append(obs, o)
			} else {
				p.Ignored++
			}
		}
		now := r.Now()
		if n := len(page.Records); n > 0 {
			p.Position = &page.Records[n-1].TS
			if st.BackfillTo == nil {
				p.BackfillFrom, p.BackfillTo = &page.Records[0].TS, &now
			}
		}
		if !page.HasMore {
			p.CaughtUp, p.BackfillDone = &now, &now
			if st.BackfillTo == nil {
				p.BackfillTo = &now
			}
		}
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			n, err := r.Proc.Enrich(ctx, tx, obs)
			if err != nil {
				return err
			}
			p.Accepted = int64(n)
			p.Dur = time.Since(began).Milliseconds()
			return SaveProgress(ctx, tx, domain.SourceBlackbox, "history", p)
		})
		if err != nil {
			return 0, err
		}
		r.succeeded(HistoryWorker, p, page.HasMore)
		if !page.HasMore {
			r.Log.Info("history pass complete", "component", "ingest", "source", HistoryWorker)
			return time.Minute, nil
		}
		return historyPause, nil
	})
}

// LoadRanges reads the stored address lists into the processor, so a restart verifies at once.
func (r *Runner) LoadRanges(ctx context.Context) error {
	return r.Proc.LoadRanges(ctx, r.Store.Write)
}

// LoadRanges reads the stored address lists, which a rebuild verifies agents against.
func (p *Processor) LoadRanges(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) error {
	rows, err := db.Query(ctx, `SELECT list_id, prefix FROM tide.agent_ranges ORDER BY list_id, prefix`)
	if err != nil {
		return fmt.Errorf("database: reading address lists: %w", err)
	}
	defer rows.Close()
	out := domain.Ranges{}
	for rows.Next() {
		var id string
		var pre netip.Prefix
		if err := rows.Scan(&id, &pre); err != nil {
			return fmt.Errorf("database: reading address lists: %w", err)
		}
		out[id] = append(out[id], pre)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: reading address lists: %w", err)
	}
	p.SetRanges(out)
	return nil
}

// RunVerification fetches each operator's address list once per refresh interval. A list that
// fails keeps its last good copy.
func (r *Runner) RunVerification(ctx context.Context, c *ranges.Client) error {
	every := r.Cfg.Agents.RefreshInterval
	if err := r.LoadRanges(ctx); err != nil {
		return err
	}
	return r.loop(ctx, VerificationWorker, SourceVerification, "lists", time.Minute, time.Hour, func(ctx context.Context) (time.Duration, error) {
		var last *time.Time
		err := r.Store.Write.QueryRow(ctx, `SELECT min(COALESCE(last_success_at, 'epoch')) FROM tide.source_state WHERE source = $1`,
			SourceVerification).Scan(&last)
		if err != nil {
			return 0, fmt.Errorf("database: reading address list state: %w", err)
		}
		if last != nil && !last.IsZero() && r.Now().Sub(*last) < every {
			if n := countLists(ctx, r); n == len(domain.RangeLists) {
				return every - r.Now().Sub(*last), nil
			}
		}
		failed := 0
		var firstErr error
		for _, l := range domain.RangeLists {
			if err := r.refreshList(ctx, c, l); err != nil {
				if errors.Is(err, context.Canceled) {
					return 0, err
				}
				failed++
				firstErr = cmpErr(firstErr, err)
				if _, serr := LoadState(ctx, r.Store.Write, SourceVerification, l.ID); serr == nil {
					RecordFailure(ctx, r.Store.Write, SourceVerification, l.ID, err)
				}
				r.Log.Warn("address list fetch failed", "component", "ingest", "source", VerificationWorker, "list", l.ID, "err", err)
			}
		}
		now := r.Now()
		r.Health.Update(VerificationWorker, func(s *health.Source) {
			s.State, s.LastSuccessAt, s.Note = "running", &now, ""
			if failed > 0 {
				s.Note = fmt.Sprintf("%d of %d address lists failed; their last good copies stay in use", failed, len(domain.RangeLists))
			}
		})
		if failed == len(domain.RangeLists) {
			return 0, firstErr
		}
		return every, nil
	})
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func countLists(ctx context.Context, r *Runner) int {
	var n int
	_ = r.Store.Write.QueryRow(ctx, `SELECT count(*) FROM tide.source_state WHERE source = $1 AND last_success_at IS NOT NULL`,
		SourceVerification).Scan(&n)
	return n
}

// refreshList fetches one list, stores it if it changed, and verifies the requests waiting for it.
func (r *Runner) refreshList(ctx context.Context, c *ranges.Client, l domain.RangeList) error {
	if _, err := LoadState(ctx, r.Store.Write, SourceVerification, l.ID); err != nil {
		return err
	}
	fctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	prefixes, err := c.Fetch(fctx, l.URL)
	cancel()
	if err != nil {
		return err
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	current := r.Proc.Ranges()
	changed := !slices.Equal(current[l.ID], prefixes)
	now := r.Now()
	p := Progress{Received: int64(len(prefixes)), Position: &now, CaughtUp: &now, WindowEnd: &now, Coverage: "loaded"}
	err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
		if changed {
			if _, err := tx.Exec(ctx, `DELETE FROM tide.agent_ranges WHERE list_id = $1`, l.ID); err != nil {
				return fmt.Errorf("database: replacing an address list: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tide.agent_ranges (list_id, prefix) SELECT $1, unnest($2::cidr[]) ON CONFLICT DO NOTHING`,
				l.ID, prefixes); err != nil {
				return fmt.Errorf("database: storing an address list: %w", err)
			}
		}
		// Requests that arrived before the list was loaded wait as unverified until now.
		n, err := r.Proc.Reverify(ctx, tx, l.ID)
		if err != nil {
			return err
		}
		p.Accepted = n
		return SaveProgress(ctx, tx, SourceVerification, l.ID, p)
	})
	if err != nil {
		return err
	}
	if changed {
		next := domain.Ranges{}
		for k, v := range current {
			next[k] = v
		}
		next[l.ID] = prefixes
		r.Proc.SetRanges(next)
		r.Log.Info("address list loaded", "component", "ingest", "source", VerificationWorker, "list", l.ID,
			"prefixes", len(prefixes), "verified_again", p.Accepted)
	}
	return nil
}
