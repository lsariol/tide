-- Tide's analytics store. Every time is UTC. IP addresses live only in
-- observation_ips (never readable by tide_reader) and visitor_ips (visitor detail).

-- +goose Up

-- Projects keep a stable ID across renames; aliases are compose project names
-- and earlier names, hosts the host names that belong to them.
CREATE TABLE tide.projects (
    id         text PRIMARY KEY,
    name       text NOT NULL,
    origin     text NOT NULL,             -- config or discovered
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tide.project_aliases (
    alias      text PRIMARY KEY,
    project_id text NOT NULL REFERENCES tide.projects (id),
    origin     text NOT NULL
);

-- A discovered host seen with two projects is marked conflict and resolves to none.
CREATE TABLE tide.project_hosts (
    host       text PRIMARY KEY,
    project_id text NOT NULL REFERENCES tide.projects (id),
    origin     text NOT NULL,
    conflict   boolean NOT NULL DEFAULT false
);

CREATE TABLE tide.project_services (
    project_id text NOT NULL REFERENCES tide.projects (id),
    service    text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (project_id, service)
);

-- The single ingestion lease: generation fences out a previous holder.
CREATE TABLE tide.lease (
    id           integer PRIMARY KEY CHECK (id = 1),
    generation   bigint NOT NULL,
    holder       text NOT NULL,
    acquired_at  timestamptz NOT NULL,
    heartbeat_at timestamptz NOT NULL
);
INSERT INTO tide.lease VALUES (1, 0, '', now(), now());

-- One row per source partition: its position and durable counters.
CREATE TABLE tide.source_state (
    source               text NOT NULL,
    partition            text NOT NULL,
    cursor               text,
    epoch                text,
    window_end           timestamptz,
    coverage             text NOT NULL DEFAULT 'unknown',
    received             bigint NOT NULL DEFAULT 0,
    accepted             bigint NOT NULL DEFAULT 0,
    ignored              bigint NOT NULL DEFAULT 0,
    deduplicated         bigint NOT NULL DEFAULT 0,
    malformed            bigint NOT NULL DEFAULT 0,
    suppressed           bigint NOT NULL DEFAULT 0,
    attrs_lost           bigint NOT NULL DEFAULT 0,
    batches              bigint NOT NULL DEFAULT 0,
    failures             bigint NOT NULL DEFAULT 0,
    consecutive_failures integer NOT NULL DEFAULT 0,
    last_batch_ms        integer,
    last_success_at      timestamptz,
    last_attempt_at      timestamptz,
    last_error           text NOT NULL DEFAULT '',
    last_error_at        timestamptz,
    newest_event_at      timestamptz,
    quota                jsonb,
    counters_since       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, partition)
);

-- Known or possible loss, from Blackbox's gaps, feed coverage, epochs and Cloudflare windows.
CREATE TABLE tide.gaps (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source      text NOT NULL,
    partition   text NOT NULL,
    kind        text NOT NULL,
    fingerprint text NOT NULL,
    container   text,
    from_ts     timestamptz,
    to_ts       timestamptz,
    detail      text NOT NULL DEFAULT '',
    noted_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, fingerprint)
);
CREATE INDEX gaps_time ON tide.gaps (to_ts, from_ts);

-- Normalized observations: one per source fact, safe typed fields only.
CREATE TABLE tide.observations (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source            text NOT NULL,
    partition         text NOT NULL,
    external_key      text NOT NULL,
    kind              text NOT NULL,
    side              text NOT NULL,
    observed_at       timestamptz NOT NULL,
    received_at       timestamptz NOT NULL DEFAULT now(),
    event_id          text,
    event_name        text,
    action            text,
    project_alias     text,
    project_id        text,
    service           text,
    container         text,
    version           text,
    host              text,
    method            text,
    path              text,
    route             text,
    status            integer,
    duration_ms       bigint,
    outcome           text,
    content_type      text,
    response_bytes    bigint,
    request_bytes     bigint,
    referrer          text,
    redirect_location text,
    ray_id            text,
    ua_class          text,
    ua_browser        text,
    ua_os             text,
    country           text,
    ip_trust          smallint NOT NULL DEFAULT 0,
    request_id        text,
    ext_event_id      text,
    cache_status      text,
    security_action   text,
    security_source   text,
    rule_id           text,
    sample_interval   integer,
    auth_allowed      boolean,
    auth_app          text,
    auth_action       text,
    attrs             jsonb,
    level             text,
    blackbox_id       bigint,
    blackbox_epoch    text,
    content_fp        text,
    truncated         boolean NOT NULL DEFAULT false,
    attrs_dropped     boolean NOT NULL DEFAULT false,
    legacy            boolean NOT NULL DEFAULT false,
    excluded          text,
    UNIQUE (source, partition, external_key)
);
CREATE INDEX observations_event ON tide.observations (event_id);
CREATE INDEX observations_time ON tide.observations (observed_at, id);
CREATE INDEX observations_fp ON tide.observations (content_fp) WHERE content_fp IS NOT NULL;

-- The client address of an observation; tide_reader can't read this table.
CREATE TABLE tide.observation_ips (
    observation_id bigint PRIMARY KEY REFERENCES tide.observations (id) ON DELETE CASCADE,
    ip             inet NOT NULL
);
CREATE INDEX observation_ips_ip ON tide.observation_ips (ip);

-- Canonical events: one per real-world happening, from one or more observations.
CREATE TABLE tide.events (
    id               text PRIMARY KEY,
    seq              bigint NOT NULL,          -- the first observation's id: the tie-breaker
    kind             text NOT NULL,
    occurred_at      timestamptz NOT NULL,
    project_id       text,
    service          text,
    host             text,
    method           text,
    path             text,
    route            text,
    event_name       text,
    action           text,
    status           integer,                  -- what the client got: the edge's, else the origin's
    origin_status    integer,
    edge_status      integer,
    duration_ms      bigint,                   -- origin time
    content_type     text,
    origin_bytes     bigint,
    edge_bytes       bigint,
    referrer         text,
    referrer_host    text,
    referrer_path    text,
    ray_id           text,
    request_id       text,
    has_origin       boolean NOT NULL DEFAULT false,
    has_edge         boolean NOT NULL DEFAULT false,
    merge_state      text NOT NULL DEFAULT 'single',   -- single, merged or ambiguous
    ip_trust         smallint NOT NULL DEFAULT 0,
    ip_conflict      boolean NOT NULL DEFAULT false,
    visitor_id       text,
    session_id       text,
    excluded         text,
    is_page_view     boolean NOT NULL DEFAULT false,
    page_view_basis  text,
    meaningful       boolean NOT NULL DEFAULT false,
    background       boolean NOT NULL DEFAULT false,
    static           boolean NOT NULL DEFAULT false,
    legacy           boolean NOT NULL DEFAULT false,
    sampled          boolean NOT NULL DEFAULT false,
    sample_interval  integer,
    security_action  text,
    security_source  text,
    rule_id          text,
    auth_allowed     boolean,
    auth_app         text,
    related_event_id text,
    outcome          text,
    ua_class         text,
    ua_browser       text,
    ua_os            text,
    country          text,
    attrs            jsonb,
    sources          text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX events_time ON tide.events (occurred_at, id);
CREATE INDEX events_project_time ON tide.events (project_id, occurred_at);
CREATE INDEX events_visitor_time ON tide.events (visitor_id, occurred_at) WHERE visitor_id IS NOT NULL;
CREATE INDEX events_session_time ON tide.events (session_id, occurred_at) WHERE session_id IS NOT NULL;
CREATE INDEX events_host_time ON tide.events (host, occurred_at);
CREATE INDEX events_ray ON tide.events (ray_id) WHERE ray_id IS NOT NULL;
CREATE INDEX events_request ON tide.events (request_id) WHERE request_id IS NOT NULL;

-- Visitors: one per trusted address per 90-day window.
CREATE TABLE tide.visitors (
    id         text PRIMARY KEY,
    epoch      bigint NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    events     bigint NOT NULL DEFAULT 0,
    page_views bigint NOT NULL DEFAULT 0,
    sessions   integer NOT NULL DEFAULT 0,
    ua_class   text,
    ua_browser text,
    ua_os      text,
    country    text
);
CREATE INDEX visitors_last_seen ON tide.visitors (last_seen, id);

-- The address behind a visitor, shown only by visitor detail.
CREATE TABLE tide.visitor_ips (
    visitor_id text NOT NULL REFERENCES tide.visitors (id) ON DELETE CASCADE,
    ip         inet NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (visitor_id, ip)
);

CREATE TABLE tide.sessions (
    id             text PRIMARY KEY,
    visitor_id     text NOT NULL REFERENCES tide.visitors (id) ON DELETE CASCADE,
    started_at     timestamptz NOT NULL,
    ended_at       timestamptz NOT NULL,
    events         integer NOT NULL,
    page_views     integer NOT NULL,
    entry_event_id text NOT NULL,
    exit_event_id  text NOT NULL,
    entry_project  text,
    entry_host     text,
    entry_path     text,
    exit_project   text,
    exit_host      text,
    exit_path      text,
    referrer       text,
    referrer_host  text,
    is_returning   boolean NOT NULL,
    projects       text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX sessions_visitor ON tide.sessions (visitor_id, started_at);
CREATE INDEX sessions_started ON tide.sessions (started_at, id);

CREATE TABLE tide.storage_samples (
    sampled_at     timestamptz PRIMARY KEY,
    database_bytes bigint NOT NULL,
    categories     jsonb NOT NULL,
    counts         jsonb NOT NULL
);

-- When each warning was last written, so a restart doesn't repeat it.
CREATE TABLE tide.warning_state (
    kind           text PRIMARY KEY,
    level          text NOT NULL,
    last_warned_at timestamptz NOT NULL
);

-- Deleted data that must not come back: keyed address digests and observation keys.
CREATE TABLE tide.suppressions (
    kind       text NOT NULL,             -- ip or observation
    value      text NOT NULL,
    reason     text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, value)
);

-- Who read visitor detail, never the address itself.
CREATE TABLE tide.access_audit (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    consumer text NOT NULL,
    action   text NOT NULL,
    subject  text NOT NULL
);

CREATE TABLE tide.maintenance_runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL,
    mode        text NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    summary     jsonb NOT NULL
);
