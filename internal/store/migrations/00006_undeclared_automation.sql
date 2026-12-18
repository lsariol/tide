-- Sessions with a browser User-Agent that behave like a program: why (probe or rapid), on the
-- session and on its browser requests, which then count as automated. Additive: NULL until the
-- next rebuild, or until a visitor's sessions are next recomputed. Also an index for when each
-- project's request lines, and its lines that record the client, begin: every answer's coverage asks.

-- +goose Up

ALTER TABLE tide.events ADD COLUMN automation text;
ALTER TABLE tide.sessions ADD COLUMN automation text;
CREATE INDEX events_project_http_start ON tide.events (project_id, legacy, occurred_at) WHERE kind = 'http';
