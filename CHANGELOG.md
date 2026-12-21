# Changelog

All notable changes to Tide. Versions follow [semantic versioning](https://semver.org).

## v0.1.4 (2026-12-21)

Projects, hostnames and analytics policies now come from the services' own labels through Sonar instead of Tide's settings, with each hostname's ownership kept over time. Paths carry their error counts, and source health and readiness report recoveries and outages correctly.

### Breaking
- **The settings keys `projects`, `discovery.hosts` and `exclusions.hosts` are removed.** Tide refuses to start while the settings file has any of them, with a message saying what replaced each; delete them before upgrading. The migration keeps the mapping they described.
- **Sonar v0.4.0 or later and a Sonar token are needed.** The compose file passes `SHARED_SONAR_TIDE_TOKEN`, Tide's token with Sonar's `monitor:read` scope, so it must exist before a deployment. Without a value the project list is off and reported as misconfigured; a value under 32 characters stops Tide from starting.

### Added
- **Projects and hostnames from Sonar.** Every five minutes (`sonar.poll_interval`) Tide reads `GET /v1/monitor/projects` from Sonar (`TIDE_SONAR_URL`, `http://sonar-api:2500` by default): each service's public URL, its `com.mobasity.host-aliases` hostnames and its `com.mobasity.analytics` policy. A Docker Compose project Tide doesn't know yet becomes a project, with origin `sonar`; one it knew under another name keeps its ID through its aliases. Ingestion and queries never wait for Sonar.
- **Hostname history** (`tide.host_owners`). Tide remembers which project owned each hostname and since when, with that ownership's policy. A request counts for the project that owned its hostname when it was made, so a hostname that moves keeps its earlier traffic with its earlier project, and a rebuild gives the same result. `/v1/hosts` shows the project that owned a hostname at the end of the range.
- **`operational-only` services.** Their requests are still stored and counted in `/v1/hosts`, but are excluded from the audience figures with the `host` reason. A policy change applies to the hostname's stored requests on its own, in batches that survive a restart, and to the edge estimates at once.
- **Safe handling of Sonar's answers.** When Sonar is unreachable, older than v0.4.0, or answers with a stale snapshot, the last good mapping stays. An invalid `analytics` label keeps the hostname's last known policy, and a new hostname with one starts operational-only. A hostname Sonar stops listing keeps its last owner. A hostname two projects claim stays with its current owner, or with none if it's new. Each case is a warning.
- **The `sonar` source** in `/v1/sources` and `/v1/status`, partition `projects`, with a capability of `reference`, so it never decides an answer's coverage. Runtime source states gain `warnings`, and each warning is also listed in the status `attention`.
- **`analytics`** on each of `/v1/hosts`' hosts: `audience`, `operational-only`, or `null` for a hostname no project owns.
- **Errors per path.** Each path in `/v1/traffic`'s `top_routes` and in an agent's `top_paths` carries `responses_4xx` and `responses_5xx`. `/v1/traffic` adds `top_failing_routes`, the 20 paths with the most 5xx answers, then 4xx, with static files and background requests included.
- **The `sonar` settings section**: `enabled` (on by default) and `poll_interval` (five minutes, between one minute and an hour).

### Fixed
- **A recovered source no longer reports its old error.** After a failure, a successful read cleared the failure count but kept `last_error`, both in `/v1/sources`' stored state and at runtime. It's now empty once a read succeeds, and `last_error_at` keeps when the last failure happened. An address list that recovers also returns from `degraded` to `running`.
- **`/readyz` during a database outage.** A database that became unreachable while its schema version was being read was reported as "the database schema is behind this version". It's now reported as "the database isn't reachable".
- **Cloudflare zone hosts** in the settings are checked and lowercased, so a host written in capitals matches the requests.
- **The order of `top_routes`** is stable when two paths have the same count.

### Changed
- **Migration `00007_host_owners.sql`** adds `tide.host_owners`, seeded from the previous release's hostname mapping, so attribution carries over. A hostname whose requests that release excluded by its hostname setting starts operational-only. `tide.project_hosts` stays, no longer written, for a rollback. No rebuild is needed after upgrading.
- **The host exclusion is decided when events are derived**, from the owner and policy at the request's time, instead of when request lines are read.
- **Internal referrers** are those on any hostname a project has had, or on a Cloudflare zone's host, with or without `www.`.

## v0.1.3 (2026-12-18)

Accuracy corrections from the first look at production figures: engagement counts real visits in consistent units, automation behind a browser's User-Agent is recognized, and comparisons, gaps and storage forecasts respect what Tide actually measured.

### Added
- **Undeclared automation.** A browser session that probes for files no site has (`/.env`, `/.git/`, `/wp-login.php`, `.php` scripts and the like, answered with a 4xx) or fetches 20 pages within 20 seconds is automated, in the new category `undeclared_automation`. Its requests and its session say which rule flagged it, in `client.automation` and `session.automation` (`probe` or `rapid`). The verdict is judged again whenever the session changes, so a late request can add to it or clear it.
- **`instrumentation`** on each project: `canonical`, `legacy` or `none`, with when its request lines and its classified lines start. A project with no request lines Tide can count also gets a coverage note: its origin figures are unknown, not zero.
- **`unverified_requests`** in the overview's `automated` section, beside verified and failed.
- **`route`** on each of `/v1/traffic`'s `top_routes`: the route template the path was served by, when the service logs one.
- **`growth_basis`** in `/v1/storage`: `samples`, `stored_data` or `none`.
- **`label`** on Cloudflare's sources in `/v1/sources`, `/v1/status` and coverage: the zone's first hostname, so a partition is recognizable without its zone ID.

### Fixed
- **Visitors and sessions count only with a page view.** A failed request, a probe or an API call alone no longer makes an engaged visitor or session, and landing pages come from those sessions only.
- **The audience counts visitors.** Browsers, operating systems and countries in `/v1/traffic` and `/v1/projects/{id}` counted requests; they now count visitors.
- **Acquisition counts sessions throughout.** External referrers, internal referrers and direct or unknown visits are all engaged sessions, so together they equal the sessions started. Referrers counted page views before.
- **Internal referrers.** A referrer on the entry host's `www.` form or on any host in the settings (projects, `exclusions.hosts`, Cloudflare zones) is internal. Before, `www.` forms and other own sites showed as external referrers.
- **Top routes** are grouped by path. A catch-all route template no longer merges every page into one row while other rows show raw paths.
- **Previous-period comparisons and trends respect coverage.** A previous value is `null` unless every project in the answer was measured throughout the previous period: requests from its first request line, traffic classes and engagement from its first line that recorded the client. Trend buckets before that are `null`, not zero.
- **Gaps follow the answer's scope.** A gap in a container of an ignored project (`ignore_projects`) no longer makes answers partial, and an answer about one project counts only gaps in its own containers, or gaps that can't be placed.
- **Storage forecasts** wait for a week of data. Two days of samples, the first holding a whole backfill, gave meaningless rates; until samples span a week, growth is estimated from the rows the last 7 days of traffic added.
- **The `host` filter** on the overview and referrals now applies to sessions and engagement, by the session's entry host.

### Changed
- **Migration `00006_undeclared_automation.sql`** adds `automation` to events and sessions, and an index on when each project's request lines begin, which every answer's coverage reads. Run `tide rebuild --apply` after upgrading so stored sessions are judged.
- **The one-time Sonar import script is removed**, with its README section. The imported hours stay in `tide.edge_history`.

## v0.1.2 (2026-12-17)

Operational traffic: every hostname's collected traffic in one answer, excluded requests included, so Tide can be the only source of HTTP traffic figures. Earlier hourly history from Sonar can be imported once for the days before Tide's own edge estimates.

### Added
- **`GET /v1/hosts`**, the operational view: for every hostname, every project and in total, all requests Tide collected at the edge and at the origin, split into included (what the audience figures count), excluded (by reason) and, at the edge, imported; status classes, bytes, cache hits and a trend. Every host is answered, not the top few, and `host` takes up to 100 names separated by commas. Each bucket says what covers it, so zero and unknown are told apart; a host Tide never read a request line for has unknown origin traffic, not zero.
- **Imported edge history** (`tide.edge_history`, migration `00005_edge_history.sql`): hourly requests, 5xx answers and bytes per hostname kept by an earlier collector, for the hours before the edge source first read. Collection never writes it; the API ignores any imported hour that Tide's own estimates cover, so nothing is counted twice; the audience figures never include it.
- **`scripts/db/import-sonar-traffic.sql`**, a one-time import of Sonar's `traffic_hours` from a CSV export: host names normalized as Tide stores them, only the hours before Tide's own estimates, safe to run again.

### Changed
- **`tide rebuild`** also assigns imported hours' hosts to projects from the settings.
- **`/v1/storage`** reports `edge_history` as its own category.

## v0.1.1 (2026-12-17)

Corrections from the first days of real traffic: engagement now counts browsers only, excluded traffic is reported by reason, and delays mean lateness.

### Added
- **`exclusions.hosts`** in the settings: hostnames left out everywhere, at the origin and at the edge, such as a private dashboard's. A host's `www.` form counts for the project its bare form belongs to.
- **Exclusions by reason**: `exclusions` in `/v1/traffic` for the origin and in its `edge` section, and `excluded_requests` in the overview's `edge`, so traffic left out of the figures stays visible.
- **`unclassified_page_views`** in the overview's `engagement`: page views from clients that are neither a browser nor declared automation, or whose client wasn't seen.
- **The `not_logged` classification basis** for requests from hand-written request lines, which never recorded the client: they stay `unknown`, and the basis says why.

### Changed
- **Engagement counts browsers only.** Page views, visitors, sessions, audiences, journeys and AI referrals count `browser` traffic; `other` and `unknown` clients, almost always scripts or lines without a client, no longer count as engagement.
- **Sessions:** requests from `other` and `unknown` clients have their own sessions, apart from a visitor's browser sessions. Sign-in decisions and custom events, which carry no client, still join the browser's.
- **`delay_seconds`** is how late a source is: unchanged for feeds and windows; how long a refresh is overdue for an address list (0 on schedule); null for a finished history pass.
- **`tide rebuild`** applies the settings' hosts to stored edge estimates (projects and host exclusions) and gives edge rows stored before this version their exclusion reason; its report counts `edge_rows_changed`.

### Breaking
- **The `traffic` filter no longer takes `browser_like`**; use `browser`.

## v0.1.0 (2026-12-17)

Tells people apart from automated traffic. Tide now names the crawlers, AI agents and tools among its requests, verifies the ones that publish their addresses, measures engagement from browser-like traffic only, counts visits from AI services, and adds Cloudflare's estimate of everything the edge served. The API's schema version is now 2, and the settings file changes shape.

### Added
- **Traffic classes.** Each request is classified from its User-Agent as `browser`, `automated`, `other` or `unknown` (no User-Agent), and the basis of that decision is kept: `user_agent`, `historical` for requests stored before this version whose line Blackbox no longer holds, or `none`.
- **A catalog of about 85 agents** with their operator, category and purpose: AI crawlers, AI search and assistant fetchers, search engines, SEO tools, link previewers, monitors, archives, security scanners, feed readers, HTTP clients and headless browsers. A client that calls itself a bot but isn't in the catalog is counted under `other_bot` by the name it declares.
- **Verification against operators' published addresses.** Tide fetches Google's, Bing's, OpenAI's, Anthropic's, Perplexity's, Apple's, DuckDuckGo's and Common Crawl's lists over HTTPS once a day and records each request from a listed agent as `verified` or `failed`. Requests that arrive before a list has loaded are verified once it does. A list that fails to load keeps its last good copy and is reported.
- **Sessions per client.** Each automated client has its own sessions, so a crawler or script on the same address as a person never joins or splits that person's visit. Sessions carry their traffic class, agent and AI referral.
- **AI referrals**: sessions arriving from ChatGPT, Perplexity, Claude, Gemini, Copilot, Meta AI, Le Chat, DeepSeek, Grok, You.com, Phind, Poe and Duck.ai.
- **Cloudflare edge traffic** from `httpRequestsAdaptiveGroups` on the Free plan, with the existing analytics token: hourly estimated requests and bytes by host, path, status, cache status, traffic class and agent, for every visitor request each zone served, cached ones included. On first start it reads back up to 29 days, then keeps the recent hours current as Cloudflare completes them. A full answer is split by hour, then read without paths, then truncated, and each loss is recorded as a gap. The estimates are reported beside origin counts and never added to them.
- **A history pass over Blackbox's feed** that classifies requests stored by v0.0.x from the User-Agent their line carried, once, at a low priority, with its progress in `/v1/sources`.
- **New endpoints**: `/v1/agents` and `/v1/agents/{id}` for automated traffic and one agent, and `/v1/catalog` for the agents, categories, AI services and address lists Tide knows.
- **New filters**: `traffic`, `agent`, `category` and `verification` on traffic, visitors and events; `traffic` and `agent` on sessions; `category` and `verification` on agents.
- **Source delay and backfill in `/v1/sources`**: `position_at`, `caught_up_at`, `delay_seconds`, `seconds_since_newest_event` and `backfill`, so a source that has fallen behind is told apart from a quiet one. A new state, `behind`, is listed in `attention` unless the source is reading its history.

### Changed
- **`/v1/overview`** reports requests by traffic class, then `engagement` (page views, visitors, sessions, pages per session, the single-page ratio and the median duration, all browser-like), `automated`, `ai_referrals` and `edge`. Page views, visitors and sessions in trends and project lists are browser-like too.
- **`/v1/traffic`** reports traffic classes, the classification basis, origin bytes and the edge estimate in place of the edge and origin split.
- **Events** carry a `client` object (traffic class, basis, browser, OS, agent, category, declared name and verification) and `referrer_ai_service`. A visitor's browser and OS come from its browser requests, never from a script on the same address.
- **`tide rebuild`** verifies agents against the address lists last loaded, and compares classes, agents and verification in its report.
- **Storage reports** have an `edge_traffic` category.

### Breaking
- **The API's `schema_version` is 2.** Fields moved or were removed: `page_views`, `visitors` and `sessions_started` in `/v1/overview` are now under `engagement`; `by_source` is gone from `/v1/traffic`; `classes` is gone from the traffic audience; events no longer have `origin_status`, `edge_status`, `merge_state` or `ip_conflict`; a visitor's client class is `traffic_class`; `lag_seconds` is replaced by `delay_seconds` in `/v1/sources`. The stored `bot` class is now `automated`.
- **The settings file changes shape.** Zones move from `cloudflare.security.zones` to `cloudflare.zones`, and `min_spacing` from `cloudflare.security` to `cloudflare`; the zones are shared by the security and edge sources. `cloudflare.edge`, `agents` and `blackbox.history` are new. `merge` and `cloudflare.logpush` are removed. A settings file with the old keys is refused at start-up.
- **The Logpush source and the edge and origin merge are removed.** Every event comes from one observation.
- **`tide probe` is removed.** A token's permissions show in `/v1/status` once its source is on.

## v0.0.1 (2026-12-17)

Prepares the Cloudflare sources for production. Nothing changes in how Tide ingests, stores or serves data.

### Changed
- **The compose file passes both Cloudflare tokens**, `TIDE_CLOUDFLARE_ACCESS_TOKEN` and `TIDE_CLOUDFLARE_ANALYTICS_TOKEN`, so `tide probe` can check them and each source can be turned on in the settings without another release. Both must exist before deploying. Each source stays off until the settings file enables it.
- **The service is labeled `com.mobasity.group: app`**, so monitoring lists Tide as an application.

## v0.0.0 (2026-12-16)

The first version: analytics for a small set of websites from their request logs, with Cloudflare's records as optional sources, behind a private read-only API.

### Added
- **Ingestion from Blackbox's log feed**, contract v1, as the feed's `tide` consumer with `SHARED_BLACKBOX_TIDE_TOKEN`. Tide saves its cursor in the same transaction as what it derived, resets and records a gap on `epoch_mismatch` or `invalid_cursor`, and waits on `cursor_ahead` and `restore_pending`.
- **Optional Cloudflare sources**, each off until its token and settings are present: Zero Trust Access login decisions and zone security events from the GraphQL Analytics API. Pagination, 429 back-off, partial pages, sampling and query quotas are handled and recorded. A Logpush design and fixtures are included, with the source refused in settings until it has a receiver.
- **Edge and origin records merged by Ray ID**, so a request seen by Cloudflare and by the site counts once, with each side's fields.
- **Visitors and sessions.** A visitor is a keyed HMAC of a trusted client address within a fixed 90-day UTC window, never linked across windows. Sessions end after 15 minutes without activity, or after 60 minutes when the next page continues the same journey. Addresses from Tide's own networks are excluded.
- **A read-only REST API on port 4040** under `/v1/`: overview, traffic, projects, visitors, sessions, events, referrals, transitions, security, status, sources and storage, with an OpenAPI document at `/v1/openapi.json` that lists every state and error code. Consumers have their own tokens and scopes (`analytics:read`, `visitor:detail`, `status:read`). Every answer says how complete its data is and is sent `Cache-Control: no-store`. Example answers for every endpoint, error and coverage state are in `internal/api/testdata/v1/`.
- **Privacy.** Each request's client address is stored apart from its event, where the API's database role can't read it, and the API shows an address only in visitor detail, to consumers with `visitor:detail`. `tide forget` deletes an address's data and records a keyed suppression so a replay doesn't bring it back.
- **A hold setting for restores.** With `hold: true` in the settings file, Tide migrates its database but reads no source and refuses every `/v1` request with `on_hold`, so the deletions made since a backup can be applied again before anyone reads the restored data.
- **`tide rebuild`** derives events, visitors and sessions again from stored observations, deterministically, with a dry run that reports the difference first.
- **Health and status.** `/healthz` answers while the server runs and `/readyz` while the database can be read, whatever the sources do. The container's healthcheck passes only once Tide has migrated and connected, so a version that can't is never reported healthy. `/v1/status` lists what needs attention: a source that is failing or stale, one that has never answered, one enabled without its token, the storage level, and a stopped ingestion.
- **Storage warnings**, logged once a day above 4 GB and once an hour above 5 GB, throttled across restarts.
- **The CLI:** `serve`, `health`, `rebuild`, `forget`, `probe`, `version` and `help`.
- **Database setup.** `scripts/db/setup.sql` creates `tide_db` and its roles, and migrations run at start-up as the migrator under an advisory lock.
