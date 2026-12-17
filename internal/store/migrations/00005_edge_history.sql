-- Hourly traffic per hostname imported once from an earlier collector, for the hours before Tide's
-- own edge estimates begin. It holds only what that collector kept: requests, 5xx answers and bytes.
-- Collection never writes it and rebuild only refreshes its project; the API ignores any hour at or
-- after the edge source's first read, so it can never add to Tide's own estimates.

-- +goose Up

CREATE TABLE tide.edge_history (
    host        text NOT NULL,
    hour        timestamptz NOT NULL CHECK (extract(epoch FROM hour) % 3600 = 0),
    project_id  text,
    requests    bigint NOT NULL CHECK (requests >= 0),
    errors_5xx  bigint NOT NULL CHECK (errors_5xx >= 0),
    bytes       bigint NOT NULL CHECK (bytes >= 0),
    source      text NOT NULL,          -- where it came from, such as sonar
    imported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host, hour)
);
CREATE INDEX edge_history_hour ON tide.edge_history (hour);

-- tide_app writes it through 00002's default privileges; the reader needs its own grant.
GRANT SELECT ON tide.edge_history TO tide_reader;
