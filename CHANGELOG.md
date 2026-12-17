# Changelog

All notable changes to Tide. Versions follow [semantic versioning](https://semver.org).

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
