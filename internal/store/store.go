// Package store is Tide's Postgres access: pools, migrations, the ingestion lease and transactions.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Advisory lock keys, in Tide's own database.
const (
	lockIngest      int64 = 0x7469646501 // one active ingestion instance
	lockMaintenance int64 = 0x7469646502 // batches share it; rebuild and deletion take it alone
)

// ErrFenced means another instance took the lease, so this one must stop writing.
var ErrFenced = errors.New("database: another Tide instance holds the ingestion lease; this one stops ingesting")

// Store holds the bounded write (tide_app) and read (tide_reader) pools.
type Store struct {
	Write *pgxpool.Pool
	Read  *pgxpool.Pool
}

// Open connects both pools; together they stay within the standard's 10 connections.
func Open(ctx context.Context, appURL, readerURL string) (*Store, error) {
	w, err := pool(ctx, appURL, "TIDE_DATABASE_URL", 6, "SET statement_timeout = '120s'")
	if err != nil {
		return nil, err
	}
	r, err := pool(ctx, readerURL, "TIDE_DATABASE_READER_URL", 4, "SET statement_timeout = '10s'; SET default_transaction_read_only = on")
	if err != nil {
		w.Close()
		return nil, err
	}
	return &Store{Write: w, Read: r}, nil
}

func pool(ctx context.Context, url, key string, max int32, setup string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database: %s isn't a valid connection string: %w", key, err)
	}
	cfg.MaxConns = max
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, setup)
		return err
	}
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %s: %w", key, err)
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := p.Ping(pctx); err != nil {
		p.Close()
		return nil, fmt.Errorf("database: can't reach the database at %s: %w", key, err)
	}
	return p, nil
}

// Close closes both pools.
func (s *Store) Close() {
	s.Write.Close()
	s.Read.Close()
}

// Lease is the held ingestion lock on its own connection, and the generation that fences writes.
type Lease struct {
	conn       *pgx.Conn
	Generation int64
}

// AcquireLease tries once to become the ingestion instance; ok is false while another holds it.
func AcquireLease(ctx context.Context, appURL, holder string) (*Lease, bool, error) {
	cfg, err := pgx.ParseConfig(appURL)
	if err != nil {
		return nil, false, fmt.Errorf("database: TIDE_DATABASE_URL isn't a valid connection string: %w", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, false, fmt.Errorf("database: connecting for the ingestion lease: %w", err)
	}
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockIngest).Scan(&got); err != nil {
		conn.Close(ctx)
		return nil, false, fmt.Errorf("database: taking the ingestion lease: %w", err)
	}
	if !got {
		conn.Close(ctx)
		return nil, false, nil
	}
	l := &Lease{conn: conn}
	err = conn.QueryRow(ctx, `UPDATE tide.lease SET generation = generation + 1, holder = $1, acquired_at = now(), heartbeat_at = now()
		WHERE id = 1 RETURNING generation`, holder).Scan(&l.Generation)
	if err != nil {
		conn.Close(ctx)
		return nil, false, fmt.Errorf("database: recording the ingestion lease: %w", err)
	}
	return l, true, nil
}

// Alive checks the lease's connection; once it's gone, so is the lock.
func (l *Lease) Alive(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return l.conn.Ping(ctx)
}

// Release gives the lock back by closing its connection.
func (l *Lease) Release() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	l.conn.Close(ctx)
}

// InBatch runs fn in one transaction that shares the maintenance lock and checks the fence.
// The fence's row lock also serializes batches from different sources, so sessions never race.
func (s *Store) InBatch(ctx context.Context, generation int64, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.Write, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, lockMaintenance); err != nil {
			return fmt.Errorf("database: waiting for maintenance: %w", err)
		}
		tag, err := tx.Exec(ctx, `UPDATE tide.lease SET heartbeat_at = now() WHERE id = 1 AND generation = $1`, generation)
		if err != nil {
			return fmt.Errorf("database: checking the ingestion lease: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrFenced
		}
		return fn(tx)
	})
}

// InMaintenance runs fn alone: ingestion batches wait until it commits or rolls back.
func (s *Store) InMaintenance(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.Write, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = 0`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMaintenance); err != nil {
			return fmt.Errorf("database: taking the maintenance lock: %w", err)
		}
		return fn(tx)
	})
}

// Ready checks the read path and the schema, as /readyz reports them.
func (s *Store) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.CheckSchemaVersion(ctx); err != nil {
		return err
	}
	var one int
	if err := s.Read.QueryRow(ctx, `SELECT 1 FROM tide.lease WHERE id = 1`).Scan(&one); err != nil {
		return fmt.Errorf("database: reading as tide_reader: %w", err)
	}
	return nil
}

// IsUnavailable reports an error that a retry may fix: a lost connection or a full or read-only disk.
func IsUnavailable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code[:2] {
		case "08", "53", "57", "25":
			return true
		}
		return false
	}
	return err != nil
}
