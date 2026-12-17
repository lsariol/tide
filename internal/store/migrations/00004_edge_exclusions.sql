-- Why an edge row is left out (user_agent, path or host), so excluded traffic stays visible by
-- reason. Additive: excluded is still written. Rows stored before this say NULL until a rebuild.

-- +goose Up

ALTER TABLE tide.edge_traffic ADD COLUMN exclusion text;
