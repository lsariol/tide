# Tide

Tide is a self-hosted, privacy-conscious analytics service for a small set of websites on one server: it reads request and event logs, works out visitors and sessions, and answers questions about them through a private, read-only API.

## Features

- **No tracking script.** Tide reads what the services already log, through [Blackbox](https://github.com/lsariol/blackbox)'s log feed. Optionally it adds Cloudflare Access sign-in decisions and sampled Cloudflare security events. Nothing runs in visitors' browsers.
- **One event per request.** A request seen both at the edge and at the origin becomes one event, matched by its Cloudflare Ray ID, method, path and time. Replays, restarts and overlapping polls never count anything twice.
- **Visitors without storing who they are.** A visitor is a keyed hash (HMAC-SHA256) of the client address within a fixed 90-day window, shown as an opaque label such as `Visitor #A82F…`. IDs never link across windows. Each request's address is kept in a table the API's read-only database role can't open. The one address behind each visitor is kept for the visitor detail endpoint, the only answer that shows it, and every read of it is audited.
- **Sessions with their evidence.** A session continues within 15 minutes of activity. It extends to 60 minutes only on the same page, or with an observed referrer from the page before. Late events recompute the sessions they touch. Each step in a journey says whether it was observed (a referrer) or inferred (chronology).
- **Honest coverage.** Every answer says which sources it rests on, whether they were current, sampled or failing, and which known gaps fall in its range. Unknown values are `null`, never zero.
- **Rebuilds and deletion.** `tide rebuild` derives everything again from stored observations, as a dry run first. `tide forget` deletes one address's data and keeps replays from bringing it back.
- **Storage warnings, no surprises.** It writes a warning to stdout once a day above 4 GB, and once an hour above 5 GB. It never deletes data to make room.

### How it works

One Go binary runs the API and the source workers in a single unprivileged container, with its own Postgres database.

| Source | What it adds | Capability |
|---|---|---|
| Blackbox log feed | Requests and custom events the services log, with blackboxlog's canonical `event=http action=request` fields. Hand-written request lines from allowlisted projects count as requests, but their copied address never defines a visitor. | Full, within Blackbox's retention |
| Cloudflare Access logs | Sign-in decisions for protected applications, without user emails | Observed |
| Cloudflare security events | Sampled firewall actions (`firewallEventsAdaptive`), each standing for `sample_interval` events | Sampled |
| Cloudflare HTTP Logpush | Edge requests; designed and covered by fixtures, but with no receiver, so it stays off | Disabled |

Each source is optional and off until its settings and token are present. A failing source is reported as degraded or inaccessible, never as zero traffic, and doesn't stop the others. Tide saves each source's position in the same transaction as what it derived from it, so a crash rolls both back together. Only one instance ingests at a time: it holds a Postgres advisory lock, and every write checks a fencing generation.

## The API

Tide listens on port 4040 on its Docker network and is never published. It answers `GET` only, with `Cache-Control: no-store`, and no CORS headers. Every `/v1/` request needs `Authorization: Bearer <token>`, and each consumer has its own token and scopes:

| Scope | Allows |
|---|---|
| `analytics:read` | The analytical endpoints, with opaque visitor labels |
| `visitor:detail` | `/v1/visitors/{id}`, including the addresses a visitor was seen from; each read is audited, and refused if it can't be |
| `status:read` | `/v1/status`, `/v1/sources` and `/v1/storage` |

| Endpoint | Returns |
|---|---|
| `GET /healthz`, `GET /readyz` | Liveness, and whether the database, its schema and the read path are ready; no token |
| `GET /v1/openapi.json` | The OpenAPI 3.1 description of every endpoint and type |
| `GET /v1/status` | Source and lease health, gaps, storage level and what needs attention |
| `GET /v1/sources` | Each source partition: position, durable and runtime counters, lag |
| `GET /v1/storage` | Database size by category, growth, projections and the oldest data |
| `GET /v1/overview` | Requests, page views, visitors and sessions with the previous period, top projects and referrers, and a trend |
| `GET /v1/traffic` | Requests per bucket, methods, status classes, edge and origin split, origin latency, bytes, audience and routes |
| `GET /v1/projects`, `GET /v1/projects/{id}` | Projects with their aliases, hosts and services, and one project's traffic and custom events |
| `GET /v1/visitors`, `GET /v1/visitors/{id}` | Visitors active in a range, and one visitor's addresses and recent sessions |
| `GET /v1/sessions`, `GET /v1/sessions/{id}` | Sessions that started in a range, and one session's timeline and transitions |
| `GET /v1/events` | Normalized events with their source references |
| `GET /v1/referrals` | External and internal referrers, landing pages, and direct or unknown sessions |
| `GET /v1/transitions` | Directed moves between projects and hosts, observed versus inferred, and visitor overlap |
| `GET /v1/security` | Access decisions and sampled security actions |

Ranges are UTC and half-open, `[from, to)`, given as RFC 3339 times: seven days up to now by default (one day for `/v1/events`), and at most 366 days. Lists take `limit` (1 to 500) and an opaque `cursor`. Unknown parameters are refused. Every analytical answer has the same envelope:

```json
{
  "schema_version": 1,
  "data": {},
  "range": { "from": "2026-03-02T00:00:00Z", "to": "2026-03-03T00:00:00Z" },
  "coverage": { "state": "partial", "sources": [], "gaps": [], "notes": [] },
  "generated_at": "2026-03-02T15:00:00Z"
}
```

`coverage.state` is `complete_within_observed_scope`, `partial`, `sampled`, `unknown`, `disabled` or `stale`. A range spanning several 90-day windows counts `visitor_windows`, not visitors, since one person is a different visitor in each window. Errors are `{"error": {"code": "...", "message": "..."}}`, with one of these codes: `unauthorized` (401), `forbidden` (403), `unknown_parameter`, `invalid_parameter`, `invalid_range` or `invalid_cursor` (400), `not_found` (404), `method_not_allowed` (405), `rate_limited` (429, with `Retry-After`), and `unavailable` or `timeout` (503).

### Identifiers and pagination

- **Visitor IDs** stay the same for an address throughout its 90-day window. One stops resolving (`404`) when its data is deleted with `tide forget`, and every one changes if the visitor key changes.
- **Session IDs** are derived from the visitor and the session's first event, so they can change after the fact. An event that arrives late (after a source outage, or a re-read of Blackbox's feed) can become a session's new first event, join two sessions into one, or split one. A consumer should treat a session ID as a current reference, not a permanent key. When `GET /v1/sessions/{id}` answers `404`, look the session up again with `GET /v1/sessions?visitor=<visitor ID>` over a range around the time it started.
- **Lists** return `next_cursor`, which is `null` on the last page. A cursor works only with the same filters and range it came from: anything else is `invalid_cursor`. Each page reflects the data when it's read, so a session that changes between pages can move or appear twice; deduplicate by ID.

### Monitoring

`/healthz` answers `200` while the HTTP server runs. `/readyz` answers `200` while the database, its schema and the read path work, and `503` with a `reason` otherwise: `starting` until the migrations have run and the connections are open, `on_hold` while the settings file has `hold: true` (see [Restoring a backup](#restoring-a-backup)), then a description of the database problem. Neither needs a token, and neither depends on a source: Tide starts, serves and stays ready while Blackbox or Cloudflare is unreachable. The container's healthcheck (`tide health`) fails while `/readyz` says `starting`, so a version that can't migrate or reach its database never turns healthy and a deployment tool can roll it back. Once Tide has been ready, the healthcheck passes while the server answers, and a later database outage shows in `/readyz` and `/v1/status` instead. `GET /v1/status` (`status:read`) says what needs attention in `attention`, a list that is empty when all is well. Each source partition has a `state`:

| `state` | Meaning |
|---|---|
| `ok` | Answering normally |
| `degraded` | Its last attempts failed; `last_error` says why |
| `stale` | No successful read for three poll intervals or five minutes, whichever is longer |
| `unknown` | It has never answered; with `consecutive_failures` above zero it is failing, such as with a wrong token |
| `disabled` | Left off in the settings. A source enabled in the settings without its token is also off, but its runtime state is `misconfigured` and it's listed in `attention`. |

Example answers for every endpoint, every error and every coverage state are in [`internal/api/testdata/v1/`](internal/api/testdata/v1/). They're generated from a synthetic two-site journey and checked by the tests.

## The CLI

The CLI runs inside the container, one command at a time:

```bash
docker exec -it tide /tide rebuild
```

| Command | What it does |
|---|---|
| `serve` | Runs the API, the source workers and the storage checks |
| `health` | The container's healthcheck. It fails until the server has migrated its database and opened its connections, then passes while the server answers. |
| `rebuild [--apply]` | Derives events, visitors and sessions again from stored observations, under a lock that pauses ingestion. Without `--apply` it reports what would change and rolls back. |
| `forget (--ip <address> \| --visitor <id>) [--apply]` | Deletes one address's observations, events, visitors and sessions, and records a keyed suppression so replays stay deleted. It reports counts, never the address. |
| `probe` | Checks, read-only, what the Cloudflare tokens can read: plan, fields, retention and limits |
| `version`, `help [command]` | Setup |

`--apply` asks for confirmation, `(y/N)`; `--yes` skips it. Without a terminal, it refuses unless `--yes` is given.

### Restoring a backup

A database backup taken before a `tide forget` still holds that address's data and lacks its suppression, so restoring it brings the data back. Tide keeps no list of forgotten addresses, so keep your own record of each request. To restore without exposing that data:

1. Add `hold: true` to the settings file and stop the container. On hold, Tide migrates its database but reads no source, and every `/v1` request is refused with `503` and the error code `on_hold`.
2. Restore the database and start the container. `/readyz` answers `503` with the reason `on_hold`, and the healthcheck passes.
3. Run `tide forget --ip <address> --apply` again for each address forgotten since the backup was taken. A dry run of the same command then finds nothing.
4. Remove `hold: true` and restart. Ingestion continues from the backup's positions, and the forgotten addresses' records that the sources still hold are counted as suppressed.

## Requirements

- Go 1.27.5
- PostgreSQL 16
- Docker, to run the container and the test stage

## Getting started

1. Create the Docker network the container joins, if it doesn't exist: `docker network create spark`.
2. Create the database and its roles: run `scripts/db/setup.sql` with `psql` as a superuser, giving a password for each login role. It's safe to run again, and never changes the password of a role that exists.

   ```bash
   psql -U postgres -d postgres -v migrator_password=... -v app_password=... -v reader_password=... -f scripts/db/setup.sql
   ```

3. Copy `.env.example` to `.env` and fill it in: the three connection strings, as the container reaches Postgres, a visitor key of at least 32 random characters (`openssl rand -hex 32`), and a token of at least 32 characters for each API consumer you want on.
4. Put a settings file at `.dev/config/tide.yaml`. `tide.example.yaml` describes every setting, and an empty file means the defaults.
5. Start it:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
   ```

The container turns `healthy` in `docker ps` once it has migrated its database. The development compose file publishes the API on `127.0.0.1:4041`. With the Vista token from `.env` in `SHARED_TIDE_VISTA_TOKEN` in your shell:

```bash
curl -H "Authorization: Bearer $SHARED_TIDE_VISTA_TOKEN" http://127.0.0.1:4041/v1/overview
```

## Configuration

Deployment values and secrets come from the environment:

| Variable | Default | Meaning |
|---|---|---|
| `APP_ENV` | `dev` | `prod`, or `dev` for readable logs |
| `TIDE_ADDR` | `:4040` | Address to listen on |
| `TIDE_VERSION` | `dev` | The version it reports |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `TIDE_CONFIG` | `/etc/tide/tide.yaml` | The settings file; a missing file means the defaults, unless this is set |
| `TIDE_DATABASE_URL` | | Postgres connection string for `tide_app` |
| `TIDE_DATABASE_MIGRATOR_URL` | | Postgres connection string for `tide_migrator`, which runs the migrations at start-up |
| `TIDE_DATABASE_READER_URL` | | Postgres connection string for `tide_reader`, which the API reads with |
| `TIDE_VISITOR_HMAC_SECRET` | | The visitor key, at least 32 characters. It's a persistent identity key: keep it and back it up with the database. Changing it changes every visitor and session ID, and stops earlier `tide forget` suppressions from matching. |
| `TIDE_BLACKBOX_URL` | `http://blackbox-api:3190` | Blackbox's API |
| `SHARED_BLACKBOX_TIDE_TOKEN` | | Tide's Blackbox token, with `feed:read` and `status:read`; the feed is off while it's empty |
| `SHARED_TIDE_VISTA_TOKEN` | | The `vista` consumer's token: `analytics:read`, `visitor:detail` and `status:read`; off while empty |
| `SHARED_TIDE_SONAR_TOKEN` | | The `sonar` consumer's token: `status:read`; off while empty |
| `TIDE_CLOUDFLARE_ACCESS_TOKEN` | | A Cloudflare token with Access: Audit Logs Read, for the Access source |
| `TIDE_CLOUDFLARE_ANALYTICS_TOKEN` | | A Cloudflare token with Zone Analytics Read on each configured zone, for security events, and Zone Read for `probe` to report the plan |

Everything else is in the YAML settings file, which refuses unknown keys: the projects with their stable IDs, aliases and hosts, which projects' hand-written request lines are allowed, exclusions (addresses, user agents, paths), page-view classification, session thresholds, storage thresholds, merge tolerance, and each Cloudflare source's windows and limits. [`tide.example.yaml`](tide.example.yaml) lists every setting with its default. A change to how projects or hosts map takes effect for new data at once; `tide rebuild` applies it to what's stored.

## Development

```bash
go test -race ./...
docker build --target test .   # gofmt, vet and the tests, as before a deploy
```

The database tests need a throwaway Postgres; without one they skip:

```bash
scripts/test-db.sh up
eval "$(scripts/test-db.sh env)"
go test -race -count=1 ./...
scripts/test-db.sh down
```

`go test ./internal/api -run 'Journey|OpenAPI|Coverage|ErrorFixtures|SourceProblems' -update` rewrites the example answers after a deliberate change to the API. `TIDE_PERF=2000 TIDE_PERF_DAYS=30 go test ./internal/api -run Performance -v` measures ingestion and query times on synthetic traffic of 2,000 requests a day.

## Deployment

`docker-compose.yml` is written for [Lighthouse](https://github.com/lsariol/lighthouse), which deploys each version tag. It expects an external Docker network named `spark` with Postgres and Blackbox on it, reads its secrets from the environment, and mounts the settings file read-only from the host. It passes every secret it names, both Cloudflare tokens included, so each must exist before a deployment, even while its source is off in the settings. The service carries the label `com.mobasity.group: app`, which tells monitoring it's an application rather than infrastructure the server depends on. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

See [LICENSE](LICENSE).
