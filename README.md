# Tide

Tide is a self-hosted, privacy-conscious analytics service for a small set of websites on one server: it reads request and event logs, works out visitors, sessions and the automated clients among them, and answers questions about them through a private, read-only API.

## Features

- **No tracking script.** Tide reads what the services already log, through [Blackbox](https://github.com/lsariol/blackbox)'s log feed. Optionally it adds Cloudflare Access sign-in decisions and sampled Cloudflare security events. Nothing runs in visitors' browsers.
- **One event per request.** Each logged request becomes one event. Replays, restarts and overlapping polls never count anything twice.
- **Automated traffic, named.** Each request's User-Agent says whether it came from a browser, an automated client (a crawler, an AI agent, a monitor, a command-line tool or a headless browser), other software, or nothing at all. About 85 known agents are named with their operator and purpose, and unknown ones that call themselves a bot are counted apart. Browser traffic isn't assumed to be human: it's only traffic from a mainstream browser that doesn't declare automation. A browser session whose behaviour no person produces, probing for files no site has (`/.env`, `/wp-login.php`) or fetching twenty pages within twenty seconds, counts as undeclared automation, with the rule that flagged it.
- **Declared versus verified.** Anyone can copy a crawler's name. Where an operator publishes the addresses its agent uses (Google, Bing, OpenAI, Anthropic, Perplexity, Apple, DuckDuckGo and Common Crawl), Tide checks each request against that list and records it as verified or failed. Other agents stay unverified.
- **Engagement apart from automation.** Page views, visitors and sessions in the engagement figures count browser traffic only, and a visitor or session counts only with at least one page view: a failed request, a probe or an API call alone isn't a visit. Software that is neither a browser nor declared automation, and requests whose client wasn't seen, are almost always scripts: their page views are reported apart as unclassified. Every automated client has its own sessions, and so do those other clients, so a crawler or script on the same address as a person never joins or splits that person's visit. Visits that arrive from an AI service's link (ChatGPT, Perplexity, Claude, Gemini, Copilot and others) are counted as AI referrals.
- **Cloudflare's edge view, kept apart.** With the Cloudflare analytics token, Tide also reads Cloudflare's hourly estimate of every request the zone served, cached ones included, from the analytics available on the Free plan. These estimates are reported beside the origin's counts and never added to them. The edge has no client addresses, so only the user-agent, path and host exclusions apply there: what they leave out (a monitor's checks, a private tool's hostname) is counted apart by reason, at the edge and at the origin, so the whole of the traffic stays visible. A `www.` host without an owner of its own counts for its bare host's project.
- **Projects and hostnames from the services' own labels.** Every five minutes Tide reads [Sonar](https://github.com/lsariol/sonar)'s list of each project's services, their public URLs, hostname aliases and analytics policy, so nothing about projects or hostnames is kept in Tide's settings. It remembers which project each hostname belonged to and since when: requests count for the project that owned their hostname when they were made, so a hostname that moves keeps its earlier traffic with its earlier project. A service labeled `operational-only`, such as a private tool, keeps every request stored and counted in the operational view, but out of the audience figures. Sonar is never asked during ingestion or a query: when it's unreachable, stale or reports a label Tide can't use, the last mapping that worked stays, and the problem is reported.
- **Operational and audience views of the same traffic.** The audience figures leave out what the exclusions say (monitors, your own address, health checks, operational-only hostnames), and a referrer on any hostname a project has had, or on a Cloudflare zone's host, is internal, never an external source. The operational view, `/v1/hosts`, counts everything Tide collected for every hostname and project, with what was excluded itemized by reason, so the two always reconcile: a host's requests are its included plus its excluded ones. Hourly traffic kept by an earlier collector, imported once into `tide.edge_history` for the time before Tide's own edge estimates begin, is labeled as imported, keeps only the figures that collector had, and never overlaps Tide's own.
- **Visitors without storing who they are.** A visitor is a keyed hash (HMAC-SHA256) of the client address within a fixed 90-day window, shown as an opaque label such as `Visitor #A82F…`. IDs never link across windows. Each request's address is kept in a table the API's read-only database role can't open. The one address behind each visitor is kept for the visitor detail endpoint, the only answer that shows it, and every read of it is audited.
- **Sessions with their evidence.** A session continues within 15 minutes of activity. It extends to 60 minutes only on the same page, or with an observed referrer from the page before. Late events recompute the sessions they touch. Each step in a journey says whether it was observed (a referrer) or inferred (chronology).
- **Honest coverage.** Every answer says which sources it rests on, whether they were current, sampled or failing, and which known gaps fall in its range, counting a gap only where it bears on the answer. Unknown values are `null`, never zero: a project that writes no request line Tide can count says so, and a comparison with the previous period, or a point in a trend, is `null` where the project wasn't yet measured.
- **Rebuilds and deletion.** `tide rebuild` derives everything again from stored observations, as a dry run first. `tide forget` deletes one address's data and keeps replays from bringing it back.
- **Storage warnings, no surprises.** It writes a warning to stdout once a day above 4 GB, and once an hour above 5 GB. It never deletes data to make room. Growth and projections wait for a week of data, so a first backfill doesn't read as a trend.

### How it works

One Go binary runs the API and the source workers in a single unprivileged container, with its own Postgres database.

| Source | What it adds | Capability |
|---|---|---|
| Blackbox log feed | Requests and custom events the services log, with blackboxlog's canonical `event=http action=request` fields. Hand-written request lines from allowlisted projects count as requests, but their copied address never defines a visitor. | Full, within Blackbox's retention |
| Blackbox history pass | Reads the feed once more from its oldest line to classify requests stored by an earlier version of Tide from the User-Agent their line carried. Requests Blackbox no longer holds keep the coarser class they were stored with, marked `historical`. A hand-written request line that never recorded the client stays `unknown`, marked `not_logged`: there is nothing to read again. | Backfill |
| Cloudflare Access logs | Sign-in decisions for protected applications, without user emails | Observed |
| Cloudflare security events | Sampled firewall actions (`firewallEventsAdaptive`), each standing for `sample_interval` events | Sampled |
| Cloudflare edge traffic | Hourly estimates of every visitor request each zone served (`httpRequestsAdaptiveGroups`, `requestSource: "eyeball"`): host, path, status, cache status and the client's class and agent, with estimated requests and bytes. The User-Agent string itself isn't kept. On its first start Tide reads back as far as Cloudflare keeps (up to 29 days by default), then re-reads the recent hours as Cloudflare completes them. | Estimated |
| Sonar's project list | Each service's public URL, hostname aliases and analytics policy, read from its labels every five minutes (`GET /v1/monitor/projects`). It decides which project each hostname belongs to and whether its traffic counts in the audience figures; it adds no traffic of its own. | Reference |
| Operators' address lists | The addresses Google, Bing, OpenAI, Anthropic, Perplexity, Apple, DuckDuckGo and Common Crawl publish for their agents, fetched over HTTPS once a day to verify agents. A list that fails keeps its last good copy. | Reference |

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
| `GET /v1/sources` | Each source partition: position, delay, quiet time, backfill progress, durable and runtime counters |
| `GET /v1/storage` | Database size by category, growth and what it's based on, projections and the oldest data |
| `GET /v1/overview` | Requests by traffic class, browser engagement (page views, visitors, sessions, pages per session, single-page ratio, median duration) with unclassified page views apart, automated traffic and its top agents, AI referrals and the edge estimate, each with the previous period where it applies, top projects and referrers, and a trend |
| `GET /v1/traffic` | Requests per bucket, methods, status classes, traffic classes and how they were decided, origin latency, bytes, the audience in visitors, the most requested paths and the paths that failed most, each with its route and its 4xx and 5xx answers, and the edge's estimate in full |
| `GET /v1/agents` | Automated traffic: totals, verification, categories, operators, each named agent's requests, pages, errors, bytes and projects, unnamed bots by the name they declare, paths, projects, a trend and the edge estimate |
| `GET /v1/agents/{id}` | One agent from the catalog: its counts, paths, projects, a trend, recent requests and its edge estimate |
| `GET /v1/catalog` | The agents Tide recognizes, the categories, the AI services it counts referrals from, and each address list with its state |
| `GET /v1/hosts` | Operational traffic for every hostname and project: all requests Tide collected at the edge and at the origin, excluded ones included and itemized by reason, status classes, bytes, cache hits and a trend, with what covers each bucket and each hostname's analytics policy |
| `GET /v1/projects`, `GET /v1/projects/{id}` | Projects with their aliases, hosts, services and instrumentation, and one project's traffic and custom events |
| `GET /v1/visitors`, `GET /v1/visitors/{id}` | Visitors active in a range, and one visitor's addresses and recent sessions |
| `GET /v1/sessions`, `GET /v1/sessions/{id}` | Sessions that started in a range, and one session's timeline and transitions |
| `GET /v1/events` | Normalized events with their source references |
| `GET /v1/referrals` | Engaged sessions by external referrer, internal referrer (a project's hostname or a zone's host) or none, and by landing page; each adds up to the sessions |
| `GET /v1/transitions` | Directed moves between projects and hosts, observed versus inferred, and visitor overlap |
| `GET /v1/security` | Access decisions and sampled security actions |

Ranges are UTC and half-open, `[from, to)`, given as RFC 3339 times: seven days up to now by default (one day for `/v1/events`), and at most 366 days. Lists take `limit` (1 to 500) and an opaque `cursor`. Unknown parameters are refused. `/v1/hosts` answers every host by default, and its `host` parameter takes up to 100 names separated by commas. `/v1/traffic`, `/v1/visitors` and `/v1/events` take these client filters; `/v1/sessions` takes `traffic` and `agent`, `/v1/agents` `category` and `verification`, and `/v1/agents/{id}` `verification`:

| Parameter | Values |
|---|---|
| `traffic` | `browser`, `automated`, `other` or `unknown` |
| `agent` | An agent ID from `/v1/catalog`, such as `gptbot` |
| `category` | A category ID from `/v1/catalog`, or `ai` for the AI categories together |
| `verification` | `verified`, `failed` or `unverified` |

Every analytical answer has the same envelope:

```json
{
  "schema_version": 2,
  "data": {},
  "range": { "from": "2026-03-02T00:00:00Z", "to": "2026-03-03T00:00:00Z" },
  "coverage": { "state": "partial", "sources": [], "gaps": [], "notes": [] },
  "generated_at": "2026-03-02T15:00:00Z"
}
```

`coverage.state` is `complete_within_observed_scope`, `partial`, `sampled`, `unknown`, `disabled` or `stale`. Edge estimates count as sampled. A range spanning several 90-day windows counts `visitor_windows`, not visitors, since one person is a different visitor in each window. Errors are `{"error": {"code": "...", "message": "..."}}`, with one of these codes: `unauthorized` (401), `forbidden` (403), `unknown_parameter`, `invalid_parameter`, `invalid_range` or `invalid_cursor` (400), `not_found` (404), `method_not_allowed` (405), `rate_limited` (429, with `Retry-After`), and `unavailable` or `timeout` (503).

### Operational traffic

`GET /v1/hosts` (`analytics:read`) takes `from`, `to`, `project`, `host` and `bucket` (`hour`, `day` or `month`). For each host, for each project and in total it gives:

- **`edge`**: Cloudflare's estimates of every request the host's visitors made, cached, excluded and imported ones included. `requests` is `included_requests` (what the audience figures count) plus `excluded_requests` (itemized in `exclusions`) plus `historical_requests` (imported hours, which carry no exclusion, class or status beyond their 5xx answers, so the rest of their requests count as status `unknown`). `edge` is `null` when no edge figures cover the range.
- **`origin`**: every request line Tide read for the host, excluded ones included, with the same split. It's `null` for a host Tide has never read a request line for, whose origin traffic is unknown rather than zero.
- **`trend`**: the buckets with traffic. The answer's `buckets` say what covers each bucket (`edge_hours`, `historical_hours`, `origin_observed`), so a bucket missing from a trend is zero where it's covered and unknown where it isn't. `edge_coverage` says where Tide's own edge estimates start and where imported hours end.

Each host's `project` is the project that owned it at the end of the range, and `analytics` is its policy now: `audience`, `operational-only` (its requests are excluded by the `host` reason), or `null` for a hostname no project owns. Edge and origin figures are never added together, and an imported hour is never counted once Tide's own estimates cover it.

### Paths and errors

Each path in `/v1/traffic`'s `top_routes`, and in an agent's `top_paths`, carries `requests`, `page_views`, `responses_4xx` and `responses_5xx`, the requests whose client got a 4xx or a 5xx status. `top_routes` are the 20 most requested pages, without static files or background requests; `top_failing_routes` are the 20 paths with the most 5xx answers, then the most 4xx, with static files and background requests included, so the errors in `status_classes` can be traced to their paths. Both count the audience's requests, under the same filters as the rest of the answer; an operational-only hostname's errors are in `/v1/hosts`.

### Identifiers and pagination

- **Visitor IDs** stay the same for an address throughout its 90-day window. One stops resolving (`404`) when its data is deleted with `tide forget`, and every one changes if the visitor key changes.
- **Session IDs** are derived from the visitor and the session's first event, so they can change after the fact. An event that arrives late (after a source outage, or a re-read of Blackbox's feed) can become a session's new first event, join two sessions into one, or split one. A consumer should treat a session ID as a current reference, not a permanent key. When `GET /v1/sessions/{id}` answers `404`, look the session up again with `GET /v1/sessions?visitor=<visitor ID>` over a range around the time it started.
- **Lists** return `next_cursor`, which is `null` on the last page. A cursor works only with the same filters and range it came from: anything else is `invalid_cursor`. Each page reflects the data when it's read, so a session that changes between pages can move or appear twice; deduplicate by ID.

### Monitoring

`/healthz` answers `200` while the HTTP server runs. `/readyz` answers `200` while the database, its schema and the read path work, and `503` with a `reason` otherwise: `starting` until the migrations have run and the connections are open, `on_hold` while the settings file has `hold: true` (see [Restoring a backup](#restoring-a-backup)), then a description of the database problem. Neither needs a token, and neither depends on a source: Tide starts, serves and stays ready while Blackbox, Cloudflare or Sonar is unreachable. The container's healthcheck (`tide health`) fails while `/readyz` says `starting`, so a version that can't migrate or reach its database never turns healthy and a deployment tool can roll it back. Once Tide has been ready, the healthcheck passes while the server answers, and a later database outage shows in `/readyz` and `/v1/status` instead. `GET /v1/status` (`status:read`) says what needs attention in `attention`, a list that is empty when all is well. Each source partition has a `state`:

| `state` | Meaning |
|---|---|
| `ok` | Answering normally |
| `degraded` | Its last attempts failed; `last_error` says why. Once a read succeeds again, `last_error` is empty and `last_error_at` keeps when the last failure happened. |
| `behind` | Answering, but it last reached the newest data more than three poll intervals or five minutes ago, whichever is longer: it's catching up after an outage, or reading its history |
| `stale` | No successful read for three poll intervals or five minutes, whichever is longer |
| `unknown` | It has never answered; with `consecutive_failures` above zero it is failing, such as with a wrong token |
| `disabled` | Left off in the settings. A source enabled in the settings without its token is also off, but its runtime state is `misconfigured` and it's listed in `attention`. |

A delay and a quiet period are told apart: `delay_seconds` is how late a source is, which for a feed or a polled window is the time since it last reached its newest data, for an address list how long its daily refresh is overdue (0 on schedule), and for a finished history pass null; and `seconds_since_newest_event` is only how long ago the newest event happened, which is long on a quiet night and says nothing about a fault. A source reading its history reports `backfill` with its range, position and progress, and isn't listed in `attention` as behind while it does. The history pass, the address lists and Sonar's project list never decide an answer's coverage. Sonar's list appears as source `sonar`, partition `projects`: its runtime `warnings` name each label Tide couldn't use and each hostname two projects claim, and they're listed in `attention` too.

Example answers for every endpoint, every error and every coverage state are in [`internal/api/testdata/v1/`](internal/api/testdata/v1/). They're generated from a synthetic journey across three sites, with people, crawlers, an impersonator and a script, and checked by the tests.

## The CLI

The CLI runs inside the container, one command at a time:

```bash
docker exec -it tide /tide rebuild
```

| Command | What it does |
|---|---|
| `serve` | Runs the API, the source workers and the storage checks |
| `health` | The container's healthcheck. It fails until the server has migrated its database and opened its connections, then passes while the server answers. |
| `rebuild [--apply]` | Derives events, visitors and sessions again from stored observations, under a lock that pauses ingestion, verifying agents against the address lists last loaded. It also applies the hostname owners and analytics policies learned from Sonar to the stored edge estimates (their projects and host exclusions) and to imported hours (their projects). Without `--apply` it reports what would change and rolls back. |
| `forget (--ip <address> \| --visitor <id>) [--apply]` | Deletes one address's observations, events, visitors and sessions, and records a keyed suppression so replays stay deleted. It reports counts, never the address. |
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
| `TIDE_SONAR_URL` | `http://sonar-api:2500` | Sonar's API |
| `SHARED_SONAR_TIDE_TOKEN` | | Tide's Sonar token, with `monitor:read`. A token under 32 characters stops Tide from starting; without one the project list is off and reported as misconfigured |
| `TIDE_CLOUDFLARE_ACCESS_TOKEN` | | A Cloudflare token with Access: Audit Logs Read, for the Access source |
| `TIDE_CLOUDFLARE_ANALYTICS_TOKEN` | | A Cloudflare token with Zone Analytics Read on each configured zone, for security events and edge traffic |

Everything else is in the YAML settings file, which refuses unknown keys: which projects' hand-written request lines are allowed, exclusions (addresses, user agents, paths), page-view classification, session thresholds, storage thresholds, the Blackbox history pass, agent verification, how often Sonar is asked (`sonar.poll_interval`, five minutes by default), the Cloudflare zones, and each Cloudflare source's windows and limits. [`tide.example.yaml`](tide.example.yaml) lists every setting with its default.

### Projects and hostnames

Projects and their hostnames come from the labels on each service's container, as Sonar reports them:

| Label | Meaning |
|---|---|
| `com.mobasity.public-url` | The service's public address; its hostname belongs to the service's project |
| `com.mobasity.host-aliases` | Other hostnames of the same service, separated by commas, such as `www.example.com` |
| `com.mobasity.analytics` | `audience` (the default) or `operational-only`, for a service whose traffic is operational, such as a private tool or a dashboard's own refreshes |

A project is named by its Docker Compose project. A project Tide already knew under another name, such as a stable ID, keeps it through its aliases in the database. When a hostname moves to another project, its earlier requests stay with the project that owned it then. When its policy changes, Tide applies the new policy to that hostname's stored requests on its own, in batches that survive a restart, and to the edge estimates at once. A hostname Sonar stops listing keeps its last owner. A hostname two projects claim stays with its current owner, or with none if it's new, until one label drops it. An invalid `analytics` label keeps the hostname's last known policy, and a new hostname with one starts operational-only. Each of these is reported as a warning.

The settings keys `projects`, `discovery.hosts` and `exclusions.hosts`, which earlier versions used for this, are refused, with a message saying what replaced each. Delete them from the settings file before upgrading; the migration keeps the mapping they described.

Cloudflare's GraphQL Analytics API is shared by every token on an account, and Tide spaces its calls by `cloudflare.min_spacing` (1.1 seconds by default) and slows down near the hourly quota. The edge source reads at most 30 days in one query, never more than Cloudflare's 31-day retention, and up to 10,000 groups a query. A busy hour that fills a query is read again without paths, then, if still full, with its smallest groups left out; both are recorded as gaps. Agent verification needs outbound HTTPS to the operators' published lists; with `agents.verify: false` Tide makes no request beyond Blackbox and Cloudflare, and every agent stays unverified.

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

`go test ./internal/api -run 'Journey|OpenAPI|Coverage|ErrorFixtures|SourceProblems' -update` rewrites the example answers after a deliberate change to the API. `TIDE_PERF=2000 TIDE_PERF_DAYS=30 go test ./internal/api -run Performance -v` measures ingestion and query times on synthetic traffic of 2,000 requests a day, a quarter of it automated, with a day of edge estimates for each day.

## Deployment

`docker-compose.yml` is written for [Lighthouse](https://github.com/lsariol/lighthouse), which deploys each version tag. It expects an external Docker network named `spark` with Postgres, Blackbox and Sonar on it, reads its secrets from the environment, and mounts the settings file read-only from the host. It passes every secret it names, both Cloudflare tokens included, so each must exist before a deployment, even while its source is off in the settings. The container needs outbound HTTPS to the operators' address lists while `agents.verify` is on. The service carries the label `com.mobasity.group: app`, which tells monitoring it's an application rather than infrastructure the server depends on. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

See [LICENSE](LICENSE).
