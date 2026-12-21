package store_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/lsariol/tide/internal/store"
	"github.com/lsariol/tide/internal/testdb"
)

// The hostnames the previous release kept from its settings become their projects' first owners.
func TestHostOwnersStartFromTheSettingsMapping(t *testing.T) {
	ctx := context.Background()
	d := testdb.Create(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := store.MigrateTo(ctx, d.MigratorURL, 6, quiet); err != nil {
		t.Fatal(err)
	}
	admin := d.Admin(t)
	for _, q := range []string{
		`INSERT INTO tide.projects (id, name, origin) VALUES ('site', 'Site', 'config'), ('tool', 'Tool', 'config'), ('other', 'other', 'discovered')`,
		`INSERT INTO tide.project_hosts (host, project_id, origin, conflict) VALUES
		   ('site.example.com', 'site', 'config', false),
		   ('tool.example.com', 'tool', 'config', false),
		   ('edge-tool.example.com', 'tool', 'config', false),
		   ('shared.example.com', 'other', 'discovered', true)`,
		`INSERT INTO tide.events (id, seq, kind, occurred_at, project_id, host, excluded) VALUES
		   ('e1', 1, 'request', '2026-12-01T10:00:00Z', 'site', 'site.example.com', NULL),
		   ('e2', 2, 'request', '2026-12-01T10:00:00Z', 'tool', 'www.tool.example.com', 'host')`,
		`INSERT INTO tide.edge_traffic (zone, hour, host, project_id, status, cache_status, ua_class, requests, bytes, sample_interval, excluded, exclusion)
		   VALUES ('example.com', '2026-12-01T10:00:00Z', 'edge-tool.example.com', 'tool', 200, 'miss', 'browser', 3, 300, 1, true, 'host')`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := store.Migrate(ctx, d.MigratorURL, quiet); err != nil {
		t.Fatal(err)
	}

	rows, err := admin.Query(ctx, `SELECT host, project_id, analytics, origin, since = '-infinity' FROM tide.host_owners ORDER BY host`)
	if err != nil {
		t.Fatal(err)
	}
	type owner struct {
		host, project, analytics, origin string
		always                           bool
	}
	var got []owner
	for rows.Next() {
		var o owner
		if err := rows.Scan(&o.host, &o.project, &o.analytics, &o.origin, &o.always); err != nil {
			t.Fatal(err)
		}
		got = append(got, o)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []owner{
		{"edge-tool.example.com", "tool", "operational-only", "config", true},
		{"site.example.com", "site", "audience", "config", true},
		{"tool.example.com", "tool", "operational-only", "config", true},
	}
	if len(got) != len(want) {
		t.Fatalf("owners = %+v, want %+v (a contested host has none)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("owner %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// The reader can see the owners; the old table stays for a rollback.
	if s, err := store.Open(ctx, d.AppURL, d.ReaderURL); err != nil {
		t.Fatal(err)
	} else {
		defer s.Close()
		var n int
		if err := s.Read.QueryRow(ctx, `SELECT count(*) FROM tide.host_owners`).Scan(&n); err != nil || n != 3 {
			t.Errorf("reader sees %d owners, err %v", n, err)
		}
		if err := s.Read.QueryRow(ctx, `SELECT count(*) FROM tide.project_hosts`).Scan(&n); err != nil || n != 4 {
			t.Errorf("project_hosts has %d rows, err %v; it must stay for a rollback", n, err)
		}
	}
}
