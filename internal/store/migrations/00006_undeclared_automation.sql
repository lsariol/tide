-- Sessions with a browser User-Agent that behave like a program: why (probe or rapid), on the
-- session and on its browser requests, which then count as automated. Additive: NULL until the
-- next rebuild, or until a visitor's sessions are next recomputed.

-- +goose Up

ALTER TABLE tide.events ADD COLUMN automation text;
ALTER TABLE tide.sessions ADD COLUMN automation text;
