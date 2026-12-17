-- Traffic classes, named agents and their verification, AI referrals, Cloudflare edge
-- estimates, and source progress. Additive: earlier columns stay and are still written.

-- +goose Up

-- Requests classified before this version said "bot"; the class is now "automated".
UPDATE tide.observations SET ua_class = 'automated' WHERE ua_class = 'bot';
UPDATE tide.events SET ua_class = 'automated' WHERE ua_class = 'bot';
UPDATE tide.visitors SET ua_class = 'automated' WHERE ua_class = 'bot';

-- ua_token is the product name an automated client declared, without its version; ua_version
-- is the classification rules that read the User-Agent. NULL means classified before them, by
-- coarser rules, with the User-Agent no longer available.
ALTER TABLE tide.observations
    ADD COLUMN ua_token   text,
    ADD COLUMN ua_version smallint;

-- events.ua_class is the traffic class: browser, automated, other or unknown.
ALTER TABLE tide.events
    ADD COLUMN agent_id           text,
    ADD COLUMN agent_category     text,
    ADD COLUMN agent_token        text,
    ADD COLUMN agent_verification text,
    ADD COLUMN client_basis       text NOT NULL DEFAULT 'none',
    ADD COLUMN referrer_service   text;

UPDATE tide.events SET client_basis = 'historical' WHERE ua_class IN ('browser', 'automated', 'other');

CREATE INDEX events_automated_time ON tide.events (occurred_at) WHERE ua_class = 'automated';
CREATE INDEX events_agent_time ON tide.events (agent_id, occurred_at) WHERE agent_id IS NOT NULL;
CREATE INDEX events_referrer_service_time ON tide.events (occurred_at) WHERE referrer_service IS NOT NULL;

-- A visitor's browser-like requests and each automated client it runs make separate sessions:
-- client_group is 'h', or 'a:' and the agent (or '~' and its token).
ALTER TABLE tide.sessions
    ADD COLUMN client_group     text NOT NULL DEFAULT 'h',
    ADD COLUMN traffic_class    text NOT NULL DEFAULT 'unknown',
    ADD COLUMN agent_id         text,
    ADD COLUMN referrer_service text;

UPDATE tide.sessions s SET traffic_class = c.class
FROM (SELECT session_id,
             CASE WHEN bool_or(ua_class = 'browser') THEN 'browser'
                  WHEN bool_or(ua_class = 'other') THEN 'other'
                  WHEN bool_or(ua_class = 'automated') THEN 'automated'
                  ELSE 'unknown' END AS class
      FROM tide.events WHERE session_id IS NOT NULL GROUP BY session_id) c
WHERE s.id = c.session_id;

-- position_at is how far a source has read; caught_up_at when it last had nothing more to read,
-- so a quiet site isn't mistaken for a delay. backfill_* describe a one-time pass over history.
ALTER TABLE tide.source_state
    ADD COLUMN position_at      timestamptz,
    ADD COLUMN caught_up_at     timestamptz,
    ADD COLUMN backfill_from    timestamptz,
    ADD COLUMN backfill_to      timestamptz,
    ADD COLUMN backfill_done_at timestamptz;

-- Cloudflare's hourly request estimates, by what the edge saw. Each zone and hour is replaced
-- whole when read again. path is NULL when the hour had to be read without it.
CREATE TABLE tide.edge_traffic (
    zone            text NOT NULL,
    hour            timestamptz NOT NULL,
    host            text NOT NULL,
    project_id      text,
    path            text,
    status          smallint NOT NULL,
    cache_status    text NOT NULL,
    ua_class        text NOT NULL,
    ua_token        text,
    agent_id        text,
    agent_category  text,
    excluded        boolean NOT NULL DEFAULT false,
    requests        bigint NOT NULL,
    bytes           bigint NOT NULL,
    sample_interval real NOT NULL
);
CREATE INDEX edge_traffic_hour ON tide.edge_traffic (hour);
CREATE INDEX edge_traffic_zone_hour ON tide.edge_traffic (zone, hour);

-- The address ranges an operator publishes for its agents, by list.
CREATE TABLE tide.agent_ranges (
    list_id text NOT NULL,
    prefix  cidr NOT NULL,
    PRIMARY KEY (list_id, prefix)
);

GRANT SELECT ON tide.edge_traffic, tide.agent_ranges TO tide_reader;
