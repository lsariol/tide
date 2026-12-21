-- Which project each hostname belonged to, and when, from the labels Sonar reports: an owner holds
-- a host from since until the next owner's since. The first owner Tide knows holds it from
-- '-infinity', since the host was already that project's before Tide learned it. analytics is the
-- owner's policy for the host's traffic, its last known value. Seeded from project_hosts, which
-- the previous release wrote from its settings file and which stays, unwritten, for a rollback; a
-- host whose requests that release left out by its hostname setting starts operational-only.
--
-- host_reapply lists hosts whose owner or policy changed after requests for them were stored:
-- those requests are derived again from from_ts, in batches, after_id being the last one done.

-- +goose Up

CREATE TABLE tide.host_owners (
    host         text NOT NULL,
    since        timestamptz NOT NULL,
    project_id   text NOT NULL REFERENCES tide.projects (id),
    analytics    text NOT NULL CHECK (analytics IN ('audience', 'operational-only')),
    origin       text NOT NULL,          -- sonar, or config and discovered from project_hosts
    noted_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,            -- the last Sonar answer that listed it; NULL before any
    PRIMARY KEY (host, since)
);

INSERT INTO tide.host_owners (host, since, project_id, analytics, origin)
SELECT ph.host, '-infinity', ph.project_id,
       CASE WHEN EXISTS (SELECT 1 FROM tide.events e
                         WHERE e.host IN (ph.host, 'www.' || ph.host) AND e.excluded = 'host')
                 OR EXISTS (SELECT 1 FROM tide.edge_traffic t
                            WHERE t.host IN (ph.host, 'www.' || ph.host) AND t.exclusion = 'host')
            THEN 'operational-only' ELSE 'audience' END,
       ph.origin
FROM tide.project_hosts ph WHERE NOT ph.conflict;

CREATE TABLE tide.host_reapply (
    host     text PRIMARY KEY,
    from_ts  timestamptz NOT NULL,
    after_id bigint NOT NULL DEFAULT 0
);

-- tide_app writes both through 00002's default privileges; the reader needs only the owners.
GRANT SELECT ON tide.host_owners TO tide_reader;
