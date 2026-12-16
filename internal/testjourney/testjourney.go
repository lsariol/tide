// Package testjourney loads the synthetic journey into a test database through the normalizer and
// processor, as the workers would, and records each source's position. Tests only.
package testjourney

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/store"
	"github.com/lsariol/tide/internal/testdb"
)

// Loaded is a database holding the journey.
type Loaded struct {
	DB    *testdb.DB
	Cfg   *config.File
	Proc  *ingest.Processor
	Norm  *ingest.Normalizer
	Lease *store.Lease
}

// Load makes a database and stores the whole journey in it.
func Load(t testing.TB) *Loaded {
	t.Helper()
	db := testdb.Open(t)
	cfg, err := config.Parse([]byte(testdb.JourneySettings))
	if err != nil {
		t.Fatal(err)
	}
	l := &Loaded{DB: db, Cfg: &cfg, Proc: ingest.NewProcessor(&cfg, testdb.JourneyKey), Norm: ingest.NewNormalizer(&cfg)}
	ctx := context.Background()
	lease, ok, err := store.AcquireLease(ctx, db.AppURL, "test")
	if err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	t.Cleanup(lease.Release)
	l.Lease = lease
	if err := ingest.SyncProjects(ctx, db.Store.Write, &cfg); err != nil {
		t.Fatal(err)
	}
	for i, page := range testdb.JourneyFeed() {
		var obs []domain.Observation
		p := ingest.Progress{SetCursor: true, Cursor: testdb.JourneyEpoch + ":" + strconv.Itoa(i+1), Epoch: testdb.JourneyEpoch, Coverage: "complete_within_retention"}
		for _, r := range page {
			o, v, _ := l.Norm.Blackbox(r, testdb.JourneyEpoch)
			p.Received++
			switch v {
			case ingest.Accepted:
				obs = append(obs, o)
			case ingest.Ignored:
				p.Ignored++
			case ingest.Malformed:
				p.Malformed++
			}
		}
		l.apply(t, domain.SourceBlackbox, "feed", obs, p)
	}
	end := testdb.JourneyNow.Add(-time.Minute)
	var obs []domain.Observation
	for _, e := range testdb.JourneyAccess() {
		o, _, _ := l.Norm.Access(e)
		obs = append(obs, o)
	}
	l.apply(t, domain.SourceAccess, "account", obs, ingest.Progress{WindowEnd: &end, Coverage: "observed", Received: int64(len(obs))})
	obs = nil
	for _, e := range testdb.JourneySecurity() {
		o, _, _ := l.Norm.Security("zone-test", e)
		obs = append(obs, o)
	}
	secEnd := testdb.JourneyNow.Add(-2 * time.Minute)
	l.apply(t, domain.SourceSecurity, "zone-test", obs, ingest.Progress{WindowEnd: &secEnd, Coverage: "sampled", Received: int64(len(obs))})
	obs = nil
	for _, e := range testdb.JourneyLogpush() {
		o, _, _ := l.Norm.Logpush("zone-test", e)
		obs = append(obs, o)
	}
	l.Apply(t, obs)
	// Positions were saved at the database's now(); the journey's clock is fixed, so move them onto it.
	if _, err := db.Store.Write.Exec(ctx, `UPDATE tide.source_state SET last_success_at = $1, last_attempt_at = $1, counters_since = $2`,
		testdb.JourneyNow.Add(-30*time.Second), testdb.JourneyDay); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *Loaded) apply(t testing.TB, source, partition string, obs []domain.Observation, p ingest.Progress) {
	t.Helper()
	ctx := context.Background()
	if _, err := ingest.LoadState(ctx, l.DB.Store.Write, source, partition); err != nil {
		t.Fatal(err)
	}
	err := l.DB.Store.InBatch(ctx, l.Lease.Generation, func(tx pgx.Tx) error {
		res, err := l.Proc.Apply(ctx, tx, obs)
		if err != nil {
			return err
		}
		p.Accepted, p.Deduplicated, p.Suppressed, p.Newest = int64(res.Accepted), int64(res.Deduplicated), int64(res.Suppressed), res.Newest
		return ingest.SaveProgress(ctx, tx, source, partition, p)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Apply stores observations in one batch without touching any source's position.
func (l *Loaded) Apply(t testing.TB, obs []domain.Observation) ingest.Result {
	t.Helper()
	var res ingest.Result
	err := l.DB.Store.InBatch(context.Background(), l.Lease.Generation, func(tx pgx.Tx) error {
		var err error
		res, err = l.Proc.Apply(context.Background(), tx, obs)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Scalar reads one value as tide_app.
func (l *Loaded) Scalar(t testing.TB, q string, args ...any) int64 {
	t.Helper()
	var v int64
	if err := l.DB.Store.Write.QueryRow(context.Background(), q, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v
}

// VisitorOf is the journey visitor ID of an address on the journey's day.
func VisitorOf(ip string) string {
	a, _ := domain.ParseIP(ip)
	return domain.VisitorID(testdb.JourneyKey, domain.EpochOf(testdb.JourneyDay), a)
}
