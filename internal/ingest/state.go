package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// State is a source partition's stored position.
type State struct {
	Cursor       string
	Epoch        string
	WindowEnd    *time.Time
	Failures     int    // consecutive failed attempts
	LastError    string // the last failure, empty once a batch succeeds after it
	BackfillTo   *time.Time
	BackfillDone bool
}

// LoadState reads a partition's position, creating its row on first use.
func LoadState(ctx context.Context, db *pgxpool.Pool, source, partition string) (State, error) {
	if _, err := db.Exec(ctx, `INSERT INTO tide.source_state (source, partition) VALUES ($1, $2) ON CONFLICT DO NOTHING`, source, partition); err != nil {
		return State{}, fmt.Errorf("database: preparing %s/%s's state: %w", source, partition, err)
	}
	var st State
	var cursor, epoch *string
	err := db.QueryRow(ctx, `SELECT cursor, epoch, window_end, consecutive_failures, last_error, backfill_to, backfill_done_at IS NOT NULL
		FROM tide.source_state WHERE source = $1 AND partition = $2`, source, partition).Scan(&cursor, &epoch, &st.WindowEnd,
		&st.Failures, &st.LastError, &st.BackfillTo, &st.BackfillDone)
	if err != nil {
		return st, fmt.Errorf("database: reading %s/%s's state: %w", source, partition, err)
	}
	st.Cursor, st.Epoch = sv(cursor), sv(epoch)
	return st, nil
}

// Progress is one successful batch: the new position and what happened to its records.
type Progress struct {
	Cursor, Epoch, Coverage                                                          string
	SetCursor                                                                        bool
	WindowEnd                                                                        *time.Time
	Received, Accepted, Ignored, Deduplicated, Malformed, Suppressed, AttrsLost, Dur int64
	Newest                                                                           time.Time
	// Position is how far the source has read, whether or not anything happened there.
	Position *time.Time
	// CaughtUp is when the source had nothing more to read, if it reached that.
	CaughtUp *time.Time
	// BackfillFrom and BackfillTo are set once, when a pass over history starts; BackfillDone ends it.
	BackfillFrom, BackfillTo *time.Time
	BackfillDone             *time.Time
}

// SaveProgress writes the position and counters in the batch's transaction.
func SaveProgress(ctx context.Context, tx pgx.Tx, source, partition string, p Progress) error {
	var newest any
	if !p.Newest.IsZero() {
		newest = p.Newest
	}
	_, err := tx.Exec(ctx, `UPDATE tide.source_state SET
		cursor = CASE WHEN $3 THEN $4 ELSE cursor END,
		epoch = COALESCE($5, epoch),
		window_end = COALESCE($6, window_end),
		coverage = COALESCE($7, coverage),
		received = received + $8, accepted = accepted + $9, ignored = ignored + $10, deduplicated = deduplicated + $11,
		malformed = malformed + $12, suppressed = suppressed + $13, attrs_lost = attrs_lost + $14,
		batches = batches + 1, last_batch_ms = $15, consecutive_failures = 0, last_error = '',
		last_success_at = now(), last_attempt_at = now(),
		newest_event_at = GREATEST(newest_event_at, $16),
		position_at = COALESCE($17, position_at),
		caught_up_at = COALESCE($18, caught_up_at),
		backfill_from = COALESCE(backfill_from, $19),
		backfill_to = COALESCE(backfill_to, $20),
		backfill_done_at = COALESCE(backfill_done_at, $21)
		WHERE source = $1 AND partition = $2`,
		source, partition, p.SetCursor, ns(p.Cursor), ns(p.Epoch), p.WindowEnd, ns(p.Coverage),
		p.Received, p.Accepted, p.Ignored, p.Deduplicated, p.Malformed, p.Suppressed, p.AttrsLost, p.Dur, newest,
		p.Position, p.CaughtUp, p.BackfillFrom, p.BackfillTo, p.BackfillDone)
	if err != nil {
		return fmt.Errorf("database: saving %s/%s's position: %w", source, partition, err)
	}
	return nil
}

// RecordFailure notes a failed attempt outside any batch; a database outage makes it fail too, which is fine.
func RecordFailure(ctx context.Context, db *pgxpool.Pool, source, partition string, cause error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	msg := cause.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, _ = db.Exec(ctx, `UPDATE tide.source_state SET failures = failures + 1, consecutive_failures = consecutive_failures + 1,
		last_error = $3, last_error_at = now(), last_attempt_at = now() WHERE source = $1 AND partition = $2`, source, partition, msg)
}

// Gap is a stretch of known or possible loss, stored once per fingerprint.
type Gap struct {
	Source, Partition, Kind, Container, Detail string
	From, To                                   *time.Time
	Fingerprint                                string // stable across polls; derived from the fields when empty
}

// SaveGap stores a gap unless the same one is already stored.
func SaveGap(ctx context.Context, tx pgx.Tx, g Gap) error {
	if g.Fingerprint == "" {
		h := sha256.New()
		fmt.Fprintf(h, "%s|%s|%s|%s|%v|%v", g.Kind, g.Partition, g.Container, g.Detail, tsOrNil(g.From), tsOrNil(g.To))
		g.Fingerprint = hex.EncodeToString(h.Sum(nil)[:16])
	}
	_, err := tx.Exec(ctx, `INSERT INTO tide.gaps (source, partition, kind, fingerprint, container, from_ts, to_ts, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (source, fingerprint) DO NOTHING`,
		g.Source, g.Partition, g.Kind, g.Fingerprint, ns(g.Container), g.From, g.To, g.Detail)
	if err != nil {
		return fmt.Errorf("database: storing a gap: %w", err)
	}
	return nil
}

func tsOrNil(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// errRetryAfter asks the loop to wait at least this long.
type errRetryAfter struct {
	err  error
	wait time.Duration
}

func (e *errRetryAfter) Error() string { return e.err.Error() }
func (e *errRetryAfter) Unwrap() error { return e.err }

func retryAfter(err error) time.Duration {
	var r *errRetryAfter
	if errors.As(err, &r) {
		return r.wait
	}
	return 0
}
