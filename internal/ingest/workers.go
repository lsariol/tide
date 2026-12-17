package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/store"
)

// Runner runs the source workers of the instance holding the ingestion lease.
type Runner struct {
	Cfg        *config.File
	Store      *store.Store
	Proc       *Processor
	Norm       *Normalizer
	Health     *health.Registry
	Log        *slog.Logger
	Now        func() time.Time
	Generation int64

	paceMu   sync.Mutex
	lastCall time.Time
	calls    []time.Time // GraphQL calls in the last 5 minutes, for the quota warning
}

// Sources are the clients for the enabled sources; a nil one is off.
type Sources struct {
	Blackbox *blackbox.Client
	Access   *cloudflare.API
	Security *cloudflare.API
}

// Run starts one worker per enabled source and waits; a fenced lease stops them all.
func (r *Runner) Run(ctx context.Context, src Sources) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	start := func(name string, f func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(ctx); errors.Is(err, store.ErrFenced) {
				cancel(err)
			}
			r.Health.Update(name, func(s *health.Source) {
				if s.State != "disabled" {
					s.State = "stopped"
				}
			})
		}()
	}
	if src.Blackbox != nil {
		start(domain.SourceBlackbox, func(ctx context.Context) error { return r.RunBlackboxFeed(ctx, src.Blackbox) })
		start(domain.SourceBlackbox+"_gaps", func(ctx context.Context) error { return r.RunBlackboxGaps(ctx, src.Blackbox) })
	}
	if src.Access != nil {
		start(domain.SourceAccess, func(ctx context.Context) error { return r.RunAccess(ctx, src.Access) })
	}
	if src.Security != nil {
		for _, z := range r.Cfg.Cloudflare.Security.Zones {
			start(domain.SourceSecurity+":"+z.Tag, func(ctx context.Context) error { return r.RunSecurity(ctx, src.Security, z) })
		}
	}
	wg.Wait()
	if err := context.Cause(ctx); errors.Is(err, store.ErrFenced) {
		return err
	}
	return nil
}

// loop runs step until ctx ends. Failures back off exponentially with jitter, forever; a lost fence stops it.
func (r *Runner) loop(ctx context.Context, name, source, partition string, minWait, maxWait time.Duration, step func(context.Context) (time.Duration, error)) error {
	failures := 0
	var lastWarn time.Time
	suppressed := 0
	r.Health.Update(name, func(s *health.Source) { s.Enabled, s.State = true, "running" })
	for {
		wait, err := step(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, store.ErrFenced) {
			r.Log.Error("ingestion stopped", "component", "ingest", "source", name, "err", err)
			return err
		}
		if err != nil {
			failures++
			wait = backoff(minWait, maxWait, failures)
			if ra := retryAfter(err); ra > wait {
				wait = ra
			}
			now := r.Now()
			r.Health.Update(name, func(s *health.Source) {
				s.State, s.LastError, s.LastErrorAt, s.Retries = "degraded", err.Error(), &now, failures
				s.Failed++
			})
			RecordFailure(ctx, r.Store.Write, source, partition, err)
			// Warnings are rate-limited: the first, then at most one a minute with the count in between.
			if failures == 1 || now.Sub(lastWarn) >= time.Minute {
				r.Log.Warn("source failed; retrying", "component", "ingest", "source", name, "err", err,
					"consecutive_failures", failures, "retry_in", wait.Round(time.Second).String(), "warnings_suppressed", suppressed)
				lastWarn, suppressed = now, 0
			} else {
				suppressed++
			}
		} else if failures > 0 {
			r.Log.Info("source recovered", "component", "ingest", "source", name, "after_failures", failures)
			failures = 0
		}
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

func backoff(minWait, maxWait time.Duration, failures int) time.Duration {
	d := minWait
	for i := 1; i < failures && d < maxWait; i++ {
		d *= 2
	}
	d = min(d, maxWait)
	// ±25% jitter, so several instances or sources don't retry in step.
	return time.Duration(float64(d) * (0.75 + rand.Float64()*0.5))
}

func (r *Runner) succeeded(name string, p Progress, backlog bool) {
	now := r.Now()
	r.Health.Update(name, func(s *health.Source) {
		s.State = "running"
		if backlog {
			s.State = "catching_up"
		}
		s.Note, s.Retries, s.LastSuccessAt, s.Backlog, s.LastBatchMS = "", 0, &now, backlog, p.Dur
		s.Received += p.Received
		s.Accepted += p.Accepted
		s.Ignored += p.Ignored
		s.Deduplicated += p.Deduplicated
		s.Malformed += p.Malformed
		s.Suppressed += p.Suppressed
	})
}

// RunBlackboxFeed follows Blackbox's log feed, saving the cursor with what each page produced.
func (r *Runner) RunBlackboxFeed(ctx context.Context, c *blackbox.Client) error {
	cfg := r.Cfg.Blackbox
	return r.loop(ctx, domain.SourceBlackbox, domain.SourceBlackbox, "feed", cfg.RetryMin, cfg.RetryMax, func(ctx context.Context) (time.Duration, error) {
		return r.blackboxStep(ctx, c)
	})
}

// blackboxStep reads and stores one page; it returns how long to wait before the next.
func (r *Runner) blackboxStep(ctx context.Context, c *blackbox.Client) (time.Duration, error) {
	cfg := r.Cfg.Blackbox
	st, err := LoadState(ctx, r.Store.Write, domain.SourceBlackbox, "feed")
	if err != nil {
		return 0, err
	}
	page, err := c.Feed(ctx, st.Cursor, cfg.Batch)
	if err != nil {
		return r.feedError(ctx, st, err)
	}
	began := time.Now()
	p := Progress{Received: int64(len(page.Records) + page.Malformed), Malformed: int64(page.Malformed)}
	obs := make([]domain.Observation, 0, len(page.Records))
	for _, rec := range page.Records {
		if rec.AttrsDropped {
			p.AttrsLost++
		}
		o, v, _ := r.Norm.Blackbox(rec, page.Coverage.Epoch)
		switch v {
		case Accepted:
			obs = append(obs, o)
		case Ignored:
			p.Ignored++
		case Malformed:
			p.Malformed++
		}
	}
	epochChanged := st.Epoch != "" && st.Epoch != page.Coverage.Epoch
	err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
		res, err := r.Proc.Apply(ctx, tx, obs)
		if err != nil {
			return err
		}
		p.Accepted, p.Deduplicated, p.Suppressed, p.Newest = int64(res.Accepted), int64(res.Deduplicated), int64(res.Suppressed), res.Newest
		if page.Coverage.RetentionGapPossible {
			detail := "Blackbox's retention deleted lines after Tide's cursor before Tide read them"
			if st.Cursor == "" {
				detail = "Tide started reading without a cursor: lines Blackbox deleted before then were never seen"
			}
			if err := SaveGap(ctx, tx, Gap{Source: domain.SourceBlackbox, Partition: "feed", Kind: "retention_gap_possible",
				To: page.Coverage.OldestAvailable, Detail: detail, Fingerprint: digest("retention", page.Coverage.Epoch, st.Cursor)}); err != nil {
				return err
			}
		}
		if epochChanged {
			if err := SaveGap(ctx, tx, Gap{Source: domain.SourceBlackbox, Partition: "feed", Kind: "epoch_changed",
				Detail: fmt.Sprintf("the feed moved from epoch %s to %s", st.Epoch, page.Coverage.Epoch)}); err != nil {
				return err
			}
		}
		p.Cursor, p.SetCursor, p.Epoch, p.Coverage = page.NextCursor, true, page.Coverage.Epoch, page.Coverage.State
		p.Dur = time.Since(began).Milliseconds()
		return SaveProgress(ctx, tx, domain.SourceBlackbox, "feed", p)
	})
	if err != nil {
		return 0, err
	}
	r.succeeded(domain.SourceBlackbox, p, page.HasMore)
	if page.HasMore {
		return 0, nil
	}
	return cfg.PollInterval, nil
}

// feedError rebootstraps after an epoch change or a refused cursor, and waits out a restore.
func (r *Runner) feedError(ctx context.Context, st State, err error) (time.Duration, error) {
	var be *blackbox.Error
	if !errors.As(err, &be) {
		return 0, err
	}
	switch be.Code {
	case blackbox.CodeEpochMismatch, blackbox.CodeInvalidCursor:
		kind := "epoch_reset"
		detail := fmt.Sprintf("Blackbox started epoch %s; Tide reads again from its oldest line and skips what it already has", be.Epoch)
		if be.Code == blackbox.CodeInvalidCursor {
			kind, detail = "cursor_refused", "Blackbox refused Tide's cursor; Tide reads again from its oldest line and skips what it already has"
		}
		err := r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			if err := SaveGap(ctx, tx, Gap{Source: domain.SourceBlackbox, Partition: "feed", Kind: kind, Detail: detail,
				Fingerprint: digest(kind, st.Epoch, be.Epoch, st.Cursor)}); err != nil {
				return err
			}
			return SaveProgress(ctx, tx, domain.SourceBlackbox, "feed", Progress{SetCursor: true, Cursor: "", Epoch: be.Epoch, Coverage: kind})
		})
		if err != nil {
			return 0, err
		}
		r.Log.Warn("Blackbox feed restarted from its oldest line", "component", "ingest", "source", domain.SourceBlackbox,
			"reason", be.Code, "old_epoch", st.Epoch, "new_epoch", be.Epoch)
		return 0, nil
	case blackbox.CodeCursorAhead, blackbox.CodeRestorePending:
		wait := be.RetryAfter
		if wait <= 0 {
			wait = 30 * time.Second
		}
		r.Health.Update(domain.SourceBlackbox, func(s *health.Source) {
			s.Note = "Blackbox answered " + be.Code + ": keeping the cursor until its operator starts a new epoch"
		})
		return 0, &errRetryAfter{err: err, wait: wait}
	}
	return 0, err
}

// RunBlackboxGaps copies Blackbox's recorded gaps, polling with an overlap and deduplicating by fingerprint.
func (r *Runner) RunBlackboxGaps(ctx context.Context, c *blackbox.Client) error {
	cfg := r.Cfg.Blackbox
	name := domain.SourceBlackbox + "_gaps"
	return r.loop(ctx, name, domain.SourceBlackbox, "gaps", cfg.RetryMin, cfg.RetryMax, func(ctx context.Context) (time.Duration, error) {
		st, err := LoadState(ctx, r.Store.Write, domain.SourceBlackbox, "gaps")
		if err != nil {
			return 0, err
		}
		now := r.Now()
		from := now.Add(-31 * 24 * time.Hour)
		if st.WindowEnd != nil {
			from = st.WindowEnd.Add(-cfg.GapOverlap)
		}
		gaps, err := c.Gaps(ctx, from, now)
		if err != nil {
			return 0, err
		}
		p := Progress{Received: int64(len(gaps)), WindowEnd: &now}
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			for _, g := range gaps {
				container := ""
				if g.Container != nil {
					container = *g.Container
				}
				detail := g.Detail
				if len(detail) > 300 {
					detail = detail[:300]
				}
				from, to := g.From.UTC(), g.To.UTC()
				if err := SaveGap(ctx, tx, Gap{Source: domain.SourceBlackbox, Partition: "docker", Kind: g.Kind,
					Container: container, From: &from, To: &to, Detail: detail}); err != nil {
					return err
				}
			}
			return SaveProgress(ctx, tx, domain.SourceBlackbox, "gaps", p)
		})
		if err != nil {
			return 0, err
		}
		r.succeeded(name, p, false)
		return cfg.GapPollInterval, nil
	})
}

// window is the next fixed window: from the stored end minus the overlap, at most size long, ending before lag.
func (r *Runner) window(st State, lookback, overlap, size, lag time.Duration) (time.Time, time.Time, bool) {
	now := r.Now()
	var start time.Time
	if st.WindowEnd == nil {
		start = now.Add(-lookback)
		if !r.Cfg.Start.IsZero() && r.Cfg.Start.After(start) {
			start = r.Cfg.Start
		}
	} else {
		start = st.WindowEnd.Add(-overlap)
	}
	end := now.Add(-lag)
	if end.Sub(start) > size {
		end = start.Add(size)
	}
	if st.WindowEnd != nil && !end.After(*st.WindowEnd) {
		return start, end, false
	}
	return start.UTC().Truncate(time.Second), end.UTC().Truncate(time.Second), end.After(start)
}

// RunAccess polls Cloudflare Access logs in ascending windows; a window commits only after all its pages.
func (r *Runner) RunAccess(ctx context.Context, api *cloudflare.API) error {
	cfg := r.Cfg.Cloudflare.Access
	return r.loop(ctx, domain.SourceAccess, domain.SourceAccess, "account", 5*time.Second, 5*time.Minute, func(ctx context.Context) (time.Duration, error) {
		st, err := LoadState(ctx, r.Store.Write, domain.SourceAccess, "account")
		if err != nil {
			return 0, err
		}
		start, end, ok := r.window(st, cfg.Lookback, cfg.Overlap, cfg.Window, cfg.Lag)
		if !ok {
			return cfg.PollInterval, nil
		}
		events, complete, err := fetchAccess(ctx, api, r.Cfg.Cloudflare.AccountID, start, end, cfg.PerPage, cfg.MaxPages)
		if err != nil {
			if cloudflare.Inaccessible(err) {
				r.Health.Update(domain.SourceAccess, func(s *health.Source) { s.Note = "inaccessible with this token: not zero traffic" })
			}
			if rl := (*cloudflare.RateLimited)(nil); errors.As(err, &rl) {
				return 0, &errRetryAfter{err: err, wait: rl.RetryAfter}
			}
			return 0, err
		}
		began := time.Now()
		p := Progress{Received: int64(len(events)), WindowEnd: &end, Coverage: "observed"}
		obs := make([]domain.Observation, 0, len(events))
		for _, e := range events {
			o, v, _ := r.Norm.Access(e)
			switch v {
			case Accepted:
				obs = append(obs, o)
			case Ignored:
				p.Ignored++
			case Malformed:
				p.Malformed++
			}
		}
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			res, err := r.Proc.Apply(ctx, tx, obs)
			if err != nil {
				return err
			}
			p.Accepted, p.Deduplicated, p.Suppressed, p.Newest = int64(res.Accepted), int64(res.Deduplicated), int64(res.Suppressed), res.Newest
			if !complete {
				if err := SaveGap(ctx, tx, Gap{Source: domain.SourceAccess, Partition: "account", Kind: "page_limit", From: &start, To: &end,
					Detail: "the window had more entries than max_pages × per_page, or pages repeated; lower cloudflare.access.window"}); err != nil {
					return err
				}
			}
			p.Dur = time.Since(began).Milliseconds()
			return SaveProgress(ctx, tx, domain.SourceAccess, "account", p)
		})
		if err != nil {
			return 0, err
		}
		behind := r.Now().Add(-cfg.Lag).Sub(end) > time.Minute
		r.succeeded(domain.SourceAccess, p, behind)
		if behind {
			return time.Second, nil
		}
		return cfg.PollInterval, nil
	})
}

// fetchAccess reads every page of a window; complete is false when the pages ran out or repeated.
func fetchAccess(ctx context.Context, api *cloudflare.API, account string, start, end time.Time, perPage, maxPages int) ([]cloudflare.AccessEvent, bool, error) {
	var all []cloudflare.AccessEvent
	prevFirst := ""
	for page := 1; page <= maxPages; page++ {
		evs, err := api.AccessRequests(ctx, account, start, end, page, perPage)
		if err != nil {
			return nil, false, err
		}
		if len(evs) > 0 {
			first := fmt.Sprintf("%v|%s|%s", evs[0].CreatedAt.UnixNano(), evs[0].RayID, evs[0].IPAddress)
			if first == prevFirst {
				return all, false, nil
			}
			prevFirst = first
		}
		all = append(all, evs...)
		if len(evs) < perPage {
			return all, true, nil
		}
	}
	return all, false, nil
}

// RunSecurity polls one zone's sampled security events, splitting a window whose page is full.
func (r *Runner) RunSecurity(ctx context.Context, api *cloudflare.API, zone config.Zone) error {
	cfg := r.Cfg.Cloudflare.Security
	name := domain.SourceSecurity + ":" + zone.Tag
	return r.loop(ctx, name, domain.SourceSecurity, zone.Tag, 5*time.Second, 5*time.Minute, func(ctx context.Context) (time.Duration, error) {
		st, err := LoadState(ctx, r.Store.Write, domain.SourceSecurity, zone.Tag)
		if err != nil {
			return 0, err
		}
		start, end, ok := r.window(st, cfg.Lookback, cfg.Overlap, cfg.Window, cfg.Lag)
		if !ok {
			return cfg.PollInterval, nil
		}
		var saturated [][2]time.Time
		events, err := r.fetchSecurity(ctx, api, zone.Tag, start, end, &saturated)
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
		p := Progress{Received: int64(len(events)), WindowEnd: &end, Coverage: "sampled"}
		obs := make([]domain.Observation, 0, len(events))
		for _, e := range events {
			o, v, _ := r.Norm.Security(zone.Tag, e)
			switch v {
			case Accepted:
				obs = append(obs, o)
			case Ignored:
				p.Ignored++
			case Malformed:
				p.Malformed++
			}
		}
		err = r.Store.InBatch(ctx, r.Generation, func(tx pgx.Tx) error {
			res, err := r.Proc.Apply(ctx, tx, obs)
			if err != nil {
				return err
			}
			p.Accepted, p.Deduplicated, p.Suppressed, p.Newest = int64(res.Accepted), int64(res.Deduplicated), int64(res.Suppressed), res.Newest
			for _, w := range saturated {
				if err := SaveGap(ctx, tx, Gap{Source: domain.SourceSecurity, Partition: zone.Tag, Kind: "saturated", From: &w[0], To: &w[1],
					Detail: "a one-second window still filled the page limit; events beyond it weren't read"}); err != nil {
					return err
				}
			}
			p.Dur = time.Since(began).Milliseconds()
			return SaveProgress(ctx, tx, domain.SourceSecurity, zone.Tag, p)
		})
		if err != nil {
			return 0, err
		}
		behind := r.Now().Add(-cfg.Lag).Sub(end) > time.Minute
		r.succeeded(name, p, behind)
		if n := r.quotaUse(); n > 240 {
			r.Health.Update(name, func(s *health.Source) {
				s.Note = fmt.Sprintf("%d GraphQL queries in 5 minutes, near Cloudflare's 300", n)
			})
			r.Log.Warn("Cloudflare GraphQL quota nearly used", "component", "ingest", "source", name, "queries_5m", n, "limit_5m", 300)
			return cfg.PollInterval, nil
		}
		if behind {
			return 0, nil
		}
		return cfg.PollInterval, nil
	})
}

// fetchSecurity reads [from, to), halving it while a page comes back full.
func (r *Runner) fetchSecurity(ctx context.Context, api *cloudflare.API, zone string, from, to time.Time, saturated *[][2]time.Time) ([]cloudflare.SecurityEvent, error) {
	limit := r.Cfg.Cloudflare.Security.Limit
	if err := r.pace(ctx); err != nil {
		return nil, err
	}
	evs, err := api.SecurityEvents(ctx, zone, from, to, limit)
	if err != nil {
		return nil, err
	}
	if len(evs) < limit {
		return evs, nil
	}
	if to.Sub(from) <= time.Second {
		*saturated = append(*saturated, [2]time.Time{from, to})
		return evs, nil
	}
	mid := from.Add(to.Sub(from) / 2).Truncate(time.Second)
	if !mid.After(from) {
		mid = from.Add(time.Second)
	}
	a, err := r.fetchSecurity(ctx, api, zone, from, mid, saturated)
	if err != nil {
		return nil, err
	}
	b, err := r.fetchSecurity(ctx, api, zone, mid, to, saturated)
	if err != nil {
		return nil, err
	}
	return append(a, b...), nil
}

// pace spaces GraphQL calls and counts them for the quota warning.
func (r *Runner) pace(ctx context.Context) error {
	r.paceMu.Lock()
	defer r.paceMu.Unlock()
	if wait := time.Until(r.lastCall.Add(r.Cfg.Cloudflare.Security.MinSpacing)); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	r.lastCall = time.Now()
	r.calls = append(r.calls, r.lastCall)
	return nil
}

func (r *Runner) quotaUse() int {
	r.paceMu.Lock()
	defer r.paceMu.Unlock()
	cut := time.Now().Add(-5 * time.Minute)
	i := 0
	for i < len(r.calls) && r.calls[i].Before(cut) {
		i++
	}
	r.calls = r.calls[i:]
	return len(r.calls)
}
