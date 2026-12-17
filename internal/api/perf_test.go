package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/store"
	"github.com/lsariol/tide/internal/testdb"
)

// TestPerformance measures ingestion and query time on synthetic traffic. It runs only with
// TIDE_PERF=<requests per day> (2000 is the normal load assumed; 20000 is 10x) and TIDE_PERF_DAYS.
func TestPerformance(t *testing.T) {
	perDay, _ := strconv.Atoi(os.Getenv("TIDE_PERF"))
	if perDay <= 0 {
		t.Skip("performance: set TIDE_PERF=2000 (and TIDE_PERF_DAYS=30) to run")
	}
	days := 30
	if d, _ := strconv.Atoi(os.Getenv("TIDE_PERF_DAYS")); d > 0 {
		days = d
	}
	db := testdb.Open(t)
	cfg, err := config.Parse([]byte(testdb.JourneySettings))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := ingest.SyncProjects(ctx, db.Store.Write, &cfg); err != nil {
		t.Fatal(err)
	}
	lease, _, err := store.AcquireLease(ctx, db.AppURL, "perf")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	norm, proc := ingest.NewNormalizer(&cfg), ingest.NewProcessor(&cfg, testdb.JourneyKey)

	end := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)
	recs := synthetic(perDay, days, end)
	// The generated records stay in memory; the service's own use is what the heap grows by beyond them.
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var sizeBefore int64
	_ = db.Store.Write.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&sizeBefore)

	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
		}
	}()
	began := time.Now()
	var batchTimes []time.Duration
	for i := 0; i < len(recs); i += 1000 {
		page := recs[i:min(i+1000, len(recs))]
		bt := time.Now()
		var obs []domain.Observation
		for _, r := range page {
			if o, v, _ := norm.Blackbox(r, "perf"); v == ingest.Accepted {
				obs = append(obs, o)
			}
		}
		err := db.Store.InBatch(ctx, lease.Generation, func(tx pgx.Tx) error {
			_, err := proc.Apply(ctx, tx, obs)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		batchTimes = append(batchTimes, time.Since(bt))
	}
	elapsed := time.Since(began)
	// Cloudflare's hourly estimates for the same days, a day per batch, as the edge worker stores them.
	eb := time.Now()
	var edgeRows int64
	for d := 0; d < days; d++ {
		from := end.Add(-time.Duration(days-d) * 24 * time.Hour)
		groups := syntheticEdge(from, perDay)
		err := db.Store.InBatch(ctx, lease.Generation, func(tx pgx.Tx) error {
			n, err := ingest.StoreEdge(ctx, tx, &cfg, proc.Rules, "zone-test", from, from.Add(24*time.Hour), groups)
			edgeRows += n
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	edgeElapsed := time.Since(eb)
	// Six days imported from an earlier collector before the edge's first hour, as after the Sonar import.
	if _, err := db.Store.Write.Exec(ctx, `INSERT INTO tide.edge_history (host, hour, project_id, requests, errors_5xx, bytes, source)
		SELECT h.host, t, NULL, 40, 1, 120000, 'sonar' FROM generate_series($1::timestamptz, $2::timestamptz - interval '1 hour', interval '1 hour') t,
		(VALUES ('www.example.com'), ('personal.example.com'), ('status.example.com')) h(host)`,
		end.Add(-time.Duration(days+6)*24*time.Hour), end.Add(-time.Duration(days)*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Store.Write.Exec(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	var sizeAfter, events, sessions, visitors int64
	_ = db.Store.Write.QueryRow(ctx, `SELECT pg_database_size(current_database()), (SELECT count(*) FROM tide.events),
		(SELECT count(*) FROM tide.sessions), (SELECT count(*) FROM tide.visitors)`).Scan(&sizeAfter, &events, &sessions, &visitors)

	t.Logf("load: %d requests/day for %d days = %d records", perDay, days, len(recs))
	t.Logf("ingest: %s, %.0f records/s, batch of 1000 p50 %s p95 %s", elapsed.Round(time.Millisecond),
		float64(len(recs))/elapsed.Seconds(), pct(batchTimes, 50), pct(batchTimes, 95))
	t.Logf("database: %d events, %d sessions, %d visitors; grew %.1f MB, %.0f bytes per event, about %.1f MB per day at this load",
		events, sessions, visitors, float64(sizeAfter-sizeBefore)/1e6, float64(sizeAfter-sizeBefore)/float64(events),
		float64(sizeAfter-sizeBefore)/1e6/float64(days))
	var edgeBytes int64
	_ = db.Store.Write.QueryRow(ctx, `SELECT pg_total_relation_size('tide.edge_traffic')`).Scan(&edgeBytes)
	t.Logf("edge: %d rows stored in %s, %.0f bytes per row with indexes", edgeRows, edgeElapsed.Round(time.Millisecond),
		float64(edgeBytes)/float64(max(edgeRows, 1)))

	reg := health.New(end)
	now := func() time.Time { return end }
	engine := &analytics.Engine{DB: db.Store.Read, Now: now, Sources: []analytics.SourceInfo{journeySources[0], journeySources[3]}}
	srv, err := New(Options{Engine: engine, Health: reg, Storage: cfg.Storage, Now: now, Available: func() bool { return true },
		Getenv: tokens(map[string]string{"SHARED_TIDE_VISTA_TOKEN": vistaToken})})
	if err != nil {
		t.Fatal(err)
	}
	var sess string
	_ = db.Store.Read.QueryRow(ctx, `SELECT id FROM tide.sessions ORDER BY events DESC LIMIT 1`).Scan(&sess)
	for _, span := range []int{7, 30} {
		q := fmt.Sprintf("from=%s&to=%s", end.Add(-time.Duration(span)*24*time.Hour).Format(time.RFC3339), end.Format(time.RFC3339))
		for _, path := range []string{"/v1/overview?" + q, "/v1/traffic?" + q, "/v1/projects?" + q, "/v1/visitors?" + q,
			"/v1/sessions?" + q, "/v1/events?" + q, "/v1/referrals?" + q, "/v1/transitions?" + q, "/v1/security?" + q,
			"/v1/projects/example-site?" + q, "/v1/agents?" + q, "/v1/agents/gptbot?" + q, "/v1/traffic?traffic=automated&" + q,
			"/v1/hosts?" + q, "/v1/hosts?bucket=hour&" + q, "/v1/sessions/" + sess} {
			var ds []time.Duration
			for i := 0; i < 20; i++ {
				st := time.Now()
				w := get(srv, path, vistaToken)
				ds = append(ds, time.Since(st))
				if w.Code != 200 {
					t.Fatalf("%s: %d %s", path, w.Code, w.Body)
				}
			}
			name, rest, _ := strings.Cut(path, "?")
			if f, _, ok := strings.Cut(rest, "&from="); ok {
				name += "?" + f
			}
			t.Logf("query %2dd %-36s p50 %7s p95 %7s", span, name, pct(ds, 50), pct(ds, 95))
		}
	}
	// Operational traffic over the imported days and the edge's own.
	q := fmt.Sprintf("from=%s&to=%s", end.Add(-time.Duration(days+6)*24*time.Hour).Format(time.RFC3339), end.Format(time.RFC3339))
	var hds []time.Duration
	for i := 0; i < 20; i++ {
		st := time.Now()
		if w := get(srv, "/v1/hosts?"+q, vistaToken); w.Code != 200 {
			t.Fatalf("hosts with history: %d %s", w.Code, w.Body)
		}
		hds = append(hds, time.Since(st))
	}
	t.Logf("query %2dd %-36s p50 %7s p95 %7s", days+6, "/v1/hosts (6 days imported)", pct(hds, 50), pct(hds, 95))
	for _, span := range []int{7, 30} {
		f := analytics.Filter{From: end.Add(-time.Duration(span) * 24 * time.Hour), To: end, Bucket: "day"}
		var ds []time.Duration
		for i := 0; i < 20; i++ {
			st := time.Now()
			if _, err := engine.Edge(ctx, f); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(st))
		}
		t.Logf("query %2dd %-36s p50 %7s p95 %7s", span, "(edge section alone)", pct(ds, 50), pct(ds, 95))
	}
	close(stop)
	// Ingestion and queries share the process, as in the service.
	t.Logf("memory: peak Go heap in use %.1f MB, %.1f MB above the generated records", float64(peak.Load())/1e6,
		float64(peak.Load()-min(peak.Load(), base.HeapInuse))/1e6)
}

func pct(ds []time.Duration, p int) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[min(len(s)-1, len(s)*p/100)].Round(100 * time.Microsecond)
}

// perfAgents are the automated clients synthetic traffic includes, beside browsers.
var perfAgents = []string{
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
	"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
	"curl/8.5.0",
	"Mozilla/5.0 (compatible; ExampleBot/0.3; +https://bot.example.org)",
}

// syntheticEdge is a day of hourly edge groups: a few hundred an hour at the normal load.
func syntheticEdge(from time.Time, perDay int) []cloudflare.EdgeGroup {
	r := rand.New(rand.NewPCG(uint64(from.Unix()), 3))
	hosts := []string{"personal.example.com", "www.example.com", "status.example.com"}
	paths := []string{"/", "/about", "/docs", "/docs/install", "/blog", "/static/app.css", "/wp-login.php", "/robots.txt"}
	uas := append([]string{"Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36"}, perfAgents...)
	caches := []string{"hit", "miss", "dynamic", "none"}
	per := max(perDay/10, 50)
	var out []cloudflare.EdgeGroup
	for h := 0; h < 24; h++ {
		for i := 0; i < per; i++ {
			out = append(out, cloudflare.EdgeGroup{Hour: from.Add(time.Duration(h) * time.Hour), Host: hosts[r.IntN(len(hosts))],
				UserAgent: uas[r.IntN(len(uas))], Path: paths[r.IntN(len(paths))] + "?v=" + strconv.Itoa(r.IntN(3)),
				Status: []int{200, 200, 200, 304, 404, 503}[r.IntN(6)], CacheStatus: caches[r.IntN(len(caches))],
				Count: int64(1 + r.IntN(40)), Bytes: int64(r.IntN(500000)), SampleInterval: float64(1 + r.IntN(3))})
		}
	}
	return out
}

// synthetic is perDay canonical requests a day over days, as sessions of a few pages and assets;
// a quarter of the visits are automated clients, and some people arrive from an AI service.
func synthetic(perDay, days int, end time.Time) []blackbox.Record {
	r := rand.New(rand.NewPCG(1, 2))
	sites := []struct{ project, host string }{
		{"personal-web", "personal.example.com"}, {"example-web", "www.example.com"}, {"status-web", "status.example.com"}}
	paths := []string{"/", "/about", "/docs", "/docs/install", "/docs/config", "/blog", "/blog/first-post", "/contact", "/pricing", "/changelog"}
	var out []blackbox.Record
	id := int64(0)
	start := end.Add(-time.Duration(days) * 24 * time.Hour)
	for d := 0; d < days; d++ {
		dayStart := start.Add(time.Duration(d) * 24 * time.Hour)
		n := 0
		for n < perDay {
			// One visit: an address, a start time, 2–8 pages with an asset each, sometimes a second site.
			var ip netip.Addr
			if r.IntN(3) == 0 {
				ip = netip.AddrFrom4([4]byte{203, 0, 113, byte(r.IntN(254) + 1)})
			} else {
				ip = netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::%x", r.IntN(4096), r.IntN(65536), r.IntN(65535)+1))
			}
			t := dayStart.Add(time.Duration(r.Int64N(int64(24 * time.Hour))))
			site := sites[r.IntN(len(sites))]
			pages := 2 + r.IntN(7)
			ua := "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"
			automated := r.IntN(4) == 0
			if automated {
				ua = perfAgents[r.IntN(len(perfAgents))]
			}
			ref := ""
			switch {
			case automated:
			case r.IntN(3) == 0:
				ref = "https://search.example.net/results"
			case r.IntN(10) == 0:
				ref = "https://chatgpt.com/"
			}
			for p := 0; p < pages && n < perDay; p++ {
				if p > 0 && r.IntN(6) == 0 {
					next := sites[r.IntN(len(sites))]
					ref = "https://" + site.host + "/"
					site = next
				}
				path := paths[r.IntN(len(paths))]
				for _, req := range []struct {
					path, ct string
				}{{path, "text/html; charset=utf-8"}, {"/static/app.css", "text/css"}} {
					if automated && req.ct == "text/css" {
						continue
					}
					id++
					attrs := map[string]any{"schema_version": 1, "event": "http", "action": "request", "host": site.host, "method": "GET",
						"path": req.path, "route": req.path, "status": 200, "duration_ms": 2 + r.IntN(40), "outcome": "ok", "content_type": req.ct,
						"response_bytes": 1000 + r.IntN(50000), "user_agent": ua,
						"client_ip": ip.String(), "ray_id": fmt.Sprintf("%016x-AMS", id), "request_id": "req-" + strconv.FormatInt(id, 10)}
					if ref != "" && req.ct != "text/css" {
						attrs["referrer"] = ref
						ref = ""
					}
					raw, _ := json.Marshal(attrs)
					proj := site.project
					out = append(out, blackbox.Record{ID: id, TS: t, Project: &proj, Service: "site", Container: proj + "-site",
						Stream: "stdout", Level: "info", Message: "request", Attrs: raw})
					n++
					t = t.Add(time.Duration(200+r.IntN(800)) * time.Millisecond)
				}
				t = t.Add(time.Duration(10+r.IntN(240)) * time.Second)
			}
		}
	}
	return out
}
