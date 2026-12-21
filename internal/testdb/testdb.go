// Package testdb gives each database test its own migrated database on the throwaway server
// that scripts/test-db.sh starts. Tests skip without it, and under -short.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/store"
)

// DB is one test's database with the three roles' connection strings.
type DB struct {
	Store       *store.Store
	AppURL      string
	ReaderURL   string
	MigratorURL string
	Name        string
}

// Open makes, migrates and opens a fresh database, dropped when the test ends.
func Open(t testing.TB) *DB {
	t.Helper()
	d := Create(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := store.Migrate(ctx, d.MigratorURL, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("testdb: migrating: %v", err)
	}
	var err error
	if d.Store, err = store.Open(ctx, d.AppURL, d.ReaderURL); err != nil {
		t.Fatalf("testdb: %v", err)
	}
	return d
}

// Create makes a fresh, empty database without migrating or opening it, for migration tests.
func Create(t testing.TB) *DB {
	t.Helper()
	if testing.Short() {
		t.Skip("database test: skipped with -short")
	}
	admin := os.Getenv("TIDE_TEST_DATABASE_ADMIN_URL")
	app, reader, migrator := os.Getenv("TIDE_TEST_DATABASE_URL"), os.Getenv("TIDE_TEST_DATABASE_READER_URL"), os.Getenv("TIDE_TEST_DATABASE_MIGRATOR_URL")
	if admin == "" || app == "" || reader == "" || migrator == "" {
		t.Skip(`database test: run scripts/test-db.sh up, then eval "$(scripts/test-db.sh env)"`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "tide_t_" + hex.EncodeToString(b)

	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("testdb: connecting as admin: %v", err)
	}
	for _, q := range []string{
		`CREATE DATABASE ` + name + ` OWNER tide_owner`,
		`REVOKE ALL ON DATABASE ` + name + ` FROM PUBLIC`,
		`GRANT CONNECT ON DATABASE ` + name + ` TO tide_migrator, tide_app, tide_reader`,
		`GRANT TEMPORARY ON DATABASE ` + name + ` TO tide_app`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			conn.Close(ctx)
			t.Fatalf("testdb: %s: %v", q, err)
		}
	}
	conn.Close(ctx)
	inner, err := pgx.Connect(ctx, withDB(t, admin, name))
	if err != nil {
		t.Fatalf("testdb: %v", err)
	}
	_, err = inner.Exec(ctx, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	inner.Close(ctx)
	if err != nil {
		t.Fatalf("testdb: %v", err)
	}

	d := &DB{AppURL: withDB(t, app, name), ReaderURL: withDB(t, reader, name), MigratorURL: withDB(t, migrator, name), Name: name}
	t.Cleanup(func() {
		if d.Store != nil {
			d.Store.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if c, err := pgx.Connect(ctx, admin); err == nil {
			_, _ = c.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
			c.Close(ctx)
		}
	})
	return d
}

// Admin connects to this test's database as the superuser, for checks no role may make.
func (d *DB) Admin(t testing.TB) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), withDB(t, os.Getenv("TIDE_TEST_DATABASE_ADMIN_URL"), d.Name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func withDB(t testing.TB, raw, name string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("testdb: %v", err)
	}
	u.Path = "/" + name
	return u.String()
}
