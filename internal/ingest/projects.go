package ingest

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lsariol/tide/internal/config"
)

// Execer is a pool or a transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// SyncProjects writes the settings file's projects, aliases and hosts, so IDs stay stable across renames.
// The processor resolves through them, so it runs before any batch and before a rebuild.
func SyncProjects(ctx context.Context, db Execer, cfg *config.File) error {
	for _, p := range cfg.Projects {
		if _, err := db.Exec(ctx, `INSERT INTO tide.projects (id, name, origin) VALUES ($1, $2, 'config')
			ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, origin = 'config', updated_at = now()`, p.ID, p.Name); err != nil {
			return fmt.Errorf("database: saving project %s: %w", p.ID, err)
		}
		for _, a := range p.Aliases {
			if _, err := db.Exec(ctx, `INSERT INTO tide.project_aliases (alias, project_id, origin) VALUES ($1, $2, 'config')
				ON CONFLICT (alias) DO UPDATE SET project_id = EXCLUDED.project_id, origin = 'config'`, a, p.ID); err != nil {
				return fmt.Errorf("database: saving alias %s: %w", a, err)
			}
		}
		for _, h := range p.Hosts {
			if _, err := db.Exec(ctx, `INSERT INTO tide.project_hosts (host, project_id, origin) VALUES ($1, $2, 'config')
				ON CONFLICT (host) DO UPDATE SET project_id = EXCLUDED.project_id, origin = 'config', conflict = false`, h, p.ID); err != nil {
				return fmt.Errorf("database: saving host %s: %w", h, err)
			}
		}
	}
	return nil
}
