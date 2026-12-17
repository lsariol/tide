-- One-time import of Sonar's hourly traffic per hostname (sonar.traffic_hours) into
-- tide.edge_history, for the hours before Tide's own edge estimates begin. Safe to run again: a
-- second run changes nothing. Runs as tide_app, after the rows are in a temporary table:
--
--   psql "$TIDE_DATABASE_URL" -v ON_ERROR_STOP=1 \
--     -c 'CREATE TEMP TABLE sonar_traffic (host text, hour timestamptz, requests bigint, errors_5xx bigint, bytes bigint)' \
--     -c '\copy sonar_traffic FROM pstdin WITH (FORMAT csv)' \
--     -f import-sonar-traffic.sql < sonar-traffic.csv

BEGIN;

-- Tide's own estimates start where the edge source first read, the earliest of any zone. Only
-- hours before it are imported, and Tide's API ignores any imported hour from it on.
CREATE TEMP TABLE import_cutoff ON COMMIT DROP AS
SELECT date_trunc('hour', COALESCE(
         (SELECT min(backfill_from) FROM tide.source_state WHERE source = 'cloudflare_edge'),
         (SELECT min(hour) FROM tide.edge_traffic)), 'UTC') AS t;

DO $$
BEGIN
    IF (SELECT t FROM import_cutoff) IS NULL THEN
        RAISE EXCEPTION 'Tide has no edge estimates yet: enable cloudflare.edge and let it read once, then import';
    END IF;
END $$;

-- Host names as Tide writes them: lower case, without a port or a trailing dot. Two spellings of
-- one host in the same hour are added together.
CREATE TEMP TABLE import_rows ON COMMIT DROP AS
SELECT host, hour, sum(requests)::bigint AS requests, sum(errors_5xx)::bigint AS errors_5xx, sum(bytes)::bigint AS bytes
FROM (
    SELECT regexp_replace(CASE WHEN strpos(h, ']') = 0 THEN regexp_replace(h, ':[^:]*$', '') ELSE h END, '\.$', '') AS host,
           date_trunc('hour', hour, 'UTC') AS hour, requests, errors_5xx, bytes
    FROM (SELECT lower(btrim(host, E' \t\r\n')) AS h, hour, requests, errors_5xx, bytes FROM sonar_traffic) s
) n
WHERE host <> '' AND hour < (SELECT t FROM import_cutoff)
GROUP BY host, hour;

-- Each host's project as the edge assigns it: its own entry, else the one without "www.". A
-- rebuild assigns them again from the settings file.
INSERT INTO tide.edge_history (host, hour, project_id, requests, errors_5xx, bytes, source)
SELECT r.host, r.hour, COALESCE(ph.project_id, pw.project_id), r.requests, r.errors_5xx, r.bytes, 'sonar'
FROM import_rows r
LEFT JOIN tide.project_hosts ph ON ph.host = r.host AND NOT ph.conflict
LEFT JOIN tide.project_hosts pw ON pw.host = regexp_replace(r.host, '^www\.', '') AND NOT pw.conflict
ON CONFLICT (host, hour) DO UPDATE SET
    requests = EXCLUDED.requests, errors_5xx = EXCLUDED.errors_5xx, bytes = EXCLUDED.bytes, source = EXCLUDED.source
WHERE (tide.edge_history.requests, tide.edge_history.errors_5xx, tide.edge_history.bytes, tide.edge_history.source)
    IS DISTINCT FROM (EXCLUDED.requests, EXCLUDED.errors_5xx, EXCLUDED.bytes, EXCLUDED.source);

-- What was read, what was kept, and what Tide now holds before its own estimates.
SELECT (SELECT t FROM import_cutoff) AS tide_edge_from,
       (SELECT count(*) FROM sonar_traffic) AS rows_read,
       (SELECT count(*) FROM import_rows) AS rows_before_tide,
       (SELECT count(*) FROM tide.edge_history WHERE source = 'sonar') AS rows_stored,
       (SELECT count(DISTINCT host) FROM tide.edge_history WHERE source = 'sonar') AS hosts,
       (SELECT min(hour) FROM tide.edge_history WHERE source = 'sonar') AS first_hour,
       (SELECT max(hour) FROM tide.edge_history WHERE source = 'sonar') AS last_hour,
       (SELECT sum(requests) FROM tide.edge_history WHERE source = 'sonar') AS requests,
       (SELECT sum(errors_5xx) FROM tide.edge_history WHERE source = 'sonar') AS errors_5xx,
       (SELECT sum(bytes) FROM tide.edge_history WHERE source = 'sonar') AS bytes;

COMMIT;
