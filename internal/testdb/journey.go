package testdb

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
)

// The journey's synthetic addresses, from the documentation ranges.
const (
	IPA     = "203.0.113.7"  // the two-site visitor
	IPB     = "2001:db8::7"  // a second visitor, signed in through Access
	IPC     = "192.0.2.44"   // a shared address: two browsers, one visitor
	IPSonar = "192.0.2.200"  // the monitor
	IPOwn   = "198.51.100.4" // an excluded address
)

// JourneyKey is the visitor key every journey test uses, so IDs are stable.
var JourneyKey = []byte("journey-test-key-0123456789abcdef0123456789")

// JourneyEpoch is the Blackbox feed epoch the journey arrives in.
const JourneyEpoch = "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d"

// JourneyDay is the journey's day; every event falls in [JourneyDay, JourneyDay+24h).
var JourneyDay = time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)

// JourneyNow is when the journey's tests run: after every event, before the lag cut-offs.
var JourneyNow = time.Date(2026, 3, 2, 15, 0, 0, 0, time.UTC)

// JourneySettings is the settings file for the journey.
const JourneySettings = `
version: 1
historical_start: 2026-03-01T00:00:00Z
projects:
  - id: personal-site
    name: Personal site
    aliases: [personal-web]
    hosts: [personal.example.com]
  - id: example-site
    name: Example site
    aliases: [example-web]
    hosts: [www.example.com]
  - id: status-site
    name: Status page
    aliases: [status-web]
    hosts: [status.example.com]
  - id: legacy-site
    aliases: [legacy-web]
    hosts: [legacy.example.com]
blackbox:
  legacy:
    - project: legacy-web
      host: legacy.example.com
classification:
  background_paths: [/api/heartbeat]
exclusions:
  ips: [198.51.100.0/24]
cloudflare:
  api_base: http://127.0.0.1
  account_id: acct-test
  access:
    enabled: true
    lookback: 4h
    window: 1h
    overlap: 10m
    lag: 1m
    per_page: 1000
  security:
    enabled: true
    zones: [{tag: zone-test, hosts: [www.example.com]}]
    lookback: 4h
    window: 1h
    overlap: 10m
    lag: 2m
    poll_interval: 1m
    min_spacing: 1ms
`

const (
	firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	chrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	safari  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1"
	android = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
)

// at is a time on the journey's day.
func at(hh, mm, ss int, ms int) time.Time {
	return JourneyDay.Add(time.Duration(hh)*time.Hour + time.Duration(mm)*time.Minute + time.Duration(ss)*time.Second + time.Duration(ms)*time.Millisecond)
}

type feedBuilder struct{ id int64 }

func (b *feedBuilder) record(ts time.Time, project, msg string, attrs any) blackbox.Record {
	b.id++
	var raw json.RawMessage
	if attrs != nil {
		raw, _ = json.Marshal(attrs)
	}
	p := project
	v := "v1.0.0"
	return blackbox.Record{ID: b.id, TS: ts, Project: &p, Service: "site", Container: project + "-site",
		Image: "example/" + project + ":1.0.0", Version: &v, Stream: "stdout", Level: "info", Message: msg, Attrs: raw}
}

// request is blackboxlog's canonical HTTP event.
func (b *feedBuilder) request(ts time.Time, project, host, method, path string, status int, ct, ip, ua string, extra map[string]any) blackbox.Record {
	a := map[string]any{"schema_version": 1, "event": "http", "action": "request", "host": host, "method": method,
		"path": path, "route": path, "status": status, "duration_ms": 4, "outcome": "ok", "content_type": ct,
		"response_bytes": 2048, "request_bytes": 0, "user_agent": ua, "client_ip": ip,
		"ray_id": fmt.Sprintf("%016x-AMS", b.id+0x1000), "request_id": fmt.Sprintf("req-%d", b.id+1), "event_id": fmt.Sprintf("ev-%d", b.id+1)}
	for k, v := range extra {
		if v == nil {
			delete(a, k)
		} else {
			a[k] = v
		}
	}
	return b.record(ts, project, "request", a)
}

// JourneyFeed is the Blackbox feed in pages, the last holding a late event.
func JourneyFeed() [][]blackbox.Record {
	b := &feedBuilder{}
	html := "text/html; charset=utf-8"
	page1 := []blackbox.Record{
		b.request(at(12, 0, 0, 0), "personal-web", "personal.example.com", "GET", "/", 200, html, IPA, firefox, nil),
		b.request(at(12, 0, 1, 0), "personal-web", "personal.example.com", "GET", "/static/site.css", 200, "text/css", IPA, firefox, nil),
		b.request(at(12, 3, 0, 0), "personal-web", "personal.example.com", "GET", "/about", 200, html, IPA, firefox, nil),
		// The Mobasity-style site, from the personal site's about page; the edge saw it too (JourneyLogpush).
		b.request(at(12, 9, 0, 0), "example-web", "www.example.com", "GET", "/", 200, html, IPA, firefox,
			map[string]any{"referrer": "https://personal.example.com/about?utm_source=x", "ray_id": "8c3f0b1e2a4d5f6e-AMS"}),
		b.request(at(12, 10, 0, 0), "example-web", "www.example.com", "GET", "/api/heartbeat", 200, "application/json", IPA, firefox, nil),
		b.request(at(12, 10, 30, 0), "example-web", "www.example.com", "POST", "/subscribe", 303, html, IPA, firefox,
			map[string]any{"request_id": "req-sub-1", "redirect_location": "/thanks"}),
		b.record(at(12, 10, 30, 500), "example-web", "newsletter subscribed", map[string]any{"schema_version": 1, "event": "newsletter",
			"action": "subscribe", "request_id": "req-sub-1", "outcome": "ok", "duration_ms": 31, "email": "visitor@example.net"}),
		b.request(at(12, 13, 0, 0), "status-web", "status.example.com", "GET", "/", 200, html, IPA, firefox, nil),
		b.request(at(12, 20, 0, 0), "status-web", "status.example.com", "GET", "/", 200, html, IPSonar, "Sonar/1.0 (+https://status.example.com)",
			map[string]any{"monitor": true}),
		b.record(at(12, 30, 0, 0), "legacy-web", "request", map[string]any{"component": "http", "method": "GET", "path": "/old",
			"status": "200", "duration_ms": "2", "ip": IPA}),
		b.record(at(12, 30, 1, 0), "blackbox", "stored batch", map[string]any{"lines": 10}),
		b.record(at(12, 30, 2, 0), "example-web", "request", map[string]any{"schema_version": 2, "event": "http", "action": "request"}),
		b.record(at(12, 30, 3, 0), "example-web", "server started", map[string]any{"addr": ":8080"}),
	}
	page2 := []blackbox.Record{
		b.request(at(12, 33, 0, 0), "status-web", "status.example.com", "GET", "/", 200, html, IPA, firefox, nil),
		b.request(at(12, 41, 0, 0), "example-web", "www.example.com", "GET", "/docs", 200, html, IPB, chrome, nil),
		b.request(at(12, 41, 30, 0), "example-web", "www.example.com", "GET", "/missing", 404, html, IPB, chrome, nil),
		b.request(at(12, 50, 0, 0), "example-web", "www.example.com", "GET", "/", 200, html, IPOwn, firefox, nil),
		b.request(at(13, 0, 0, 0), "example-web", "www.example.com", "GET", "/", 200, html, IPC, safari,
			map[string]any{"referrer": "https://search.example.net/results?q=example"}),
		b.request(at(13, 2, 0, 0), "example-web", "www.example.com", "GET", "/docs", 200, html, IPC, android, nil),
		b.request(at(14, 0, 0, 0), "personal-web", "personal.example.com", "GET", "/", 200, html, IPA, firefox, nil),
	}
	dropped := b.record(at(14, 0, 1, 0), "example-web", "request", nil)
	dropped.AttrsDropped = true
	page3 := []blackbox.Record{
		// Late: it happened at 12:05 but arrives after 14:00.
		b.request(at(12, 5, 0, 0), "personal-web", "personal.example.com", "GET", "/projects", 200, html, IPA, firefox, nil),
		dropped,
	}
	return [][]blackbox.Record{page1, page2, page3}
}

// JourneyAccess is the Access log: a denial for visitor A, a sign-in for visitor B.
func JourneyAccess() []cloudflare.AccessEvent {
	return []cloudflare.AccessEvent{
		{Action: "login", Allowed: false, AppDomain: "admin.example.com", AppUID: "app-0001", Connection: "onetimepin",
			CreatedAt: at(12, 11, 0, 0), IPAddress: IPA, RayID: "5b4a39281706f5e4"},
		{Action: "login", Allowed: true, AppDomain: "admin.example.com/panel", AppUID: "app-0001", Connection: "onetimepin",
			CreatedAt: at(12, 40, 0, 0), IPAddress: IPB, RayID: "9a1b2c3d4e5f6a7b"},
	}
}

// JourneySecurity is one sampled security action against visitor A.
func JourneySecurity() []cloudflare.SecurityEvent {
	return []cloudflare.SecurityEvent{
		{Action: "managed_challenge", ClientIP: IPA, Host: "www.example.com", Method: "GET", Path: "/wp-login.php",
			Datetime: at(12, 12, 0, 0), RayName: "7f6e5d4c3b2a1908", RuleID: "rule-0001", Source: "firewallCustom",
			SampleInterval: 10, EdgeResponseStatus: 403, Country: "NL", UserAgent: firefox},
	}
}

// JourneyLogpush is what the edge would add: the 12:09 request again, and a page only the cache served.
func JourneyLogpush() []cloudflare.LogpushRequest {
	return []cloudflare.LogpushRequest{
		{RayID: "8c3f0b1e2a4d5f6e", EdgeStartTimestamp: at(12, 9, 0, 200), ClientIP: IPA, ClientRequestHost: "www.example.com",
			ClientRequestMethod: "GET", ClientRequestPath: "/", ClientRequestReferer: "https://personal.example.com/about",
			ClientRequestUserAgent: firefox, EdgeResponseStatus: 200, OriginResponseStatus: 200, EdgeResponseBytes: 2300,
			EdgeResponseContentType: "text/html; charset=utf-8", CacheCacheStatus: "miss", ClientCountry: "nl"},
		{RayID: "6e5d4c3b2a190807", EdgeStartTimestamp: at(12, 42, 0, 0), ClientIP: IPB, ClientRequestHost: "www.example.com",
			ClientRequestMethod: "GET", ClientRequestPath: "/guide", ClientRequestUserAgent: chrome, EdgeResponseStatus: 200,
			EdgeResponseBytes: 4100, EdgeResponseContentType: "text/html", CacheCacheStatus: "hit", ClientCountry: "de"},
	}
}

// FeedServer is a mock blackbox-api serving pages under an epoch; Errors queue answers to send first.
type FeedServer struct {
	*httptest.Server
	mu     sync.Mutex
	pages  [][]blackbox.Record
	epoch  string
	Errors []FeedError
	Calls  int
	Gaps   []blackbox.Gap
	// RetentionGap marks the first page as possibly missing older lines.
	RetentionGap bool
}

// FeedError is one queued error answer.
type FeedError struct {
	Status     int
	Code       string
	Epoch      string
	RetryAfter int
}

// NewFeedServer starts the mock; cursors are "<epoch>:<page>".
func NewFeedServer(pages [][]blackbox.Record, epoch string) *FeedServer {
	f := &FeedServer{pages: pages, epoch: epoch}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Reset replaces the pages and epoch, as a Blackbox restore would.
func (f *FeedServer) Reset(pages [][]blackbox.Record, epoch string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages, f.epoch = pages, epoch
}

// Final is the cursor after the last page.
func (f *FeedServer) Final() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprintf("%s:%d", f.epoch, len(f.pages))
}

func (f *FeedServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	w.Header().Set("Content-Type", "application/json")
	if len(f.Errors) > 0 {
		e := f.Errors[0]
		f.Errors = f.Errors[1:]
		if e.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
		}
		w.WriteHeader(e.Status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "mock " + e.Code, "code": e.Code, "epoch": e.Epoch})
		return
	}
	if r.URL.Path == "/v1/gaps" {
		_ = json.NewEncoder(w).Encode(map[string]any{"gaps": append([]blackbox.Gap{}, f.Gaps...)})
		return
	}
	next := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		ep, n, ok := strings.Cut(c, ":")
		if !ok || ep != f.epoch {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "other epoch", "code": "epoch_mismatch", "epoch": f.epoch})
			return
		}
		next, _ = strconv.Atoi(n)
	}
	recs := []blackbox.Record{}
	if next < len(f.pages) {
		recs = f.pages[next]
		next++
	}
	var oldest *time.Time
	if len(f.pages) > 0 && len(f.pages[0]) > 0 {
		t := f.pages[0][0].TS
		oldest = &t
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"records": recs, "next_cursor": fmt.Sprintf("%s:%d", f.epoch, next), "has_more": next < len(f.pages),
		"coverage": map[string]any{"state": "complete_within_retention", "epoch": f.epoch,
			"retention_gap_possible": f.RetentionGap && r.URL.Query().Get("cursor") == "", "oldest_available_ts": oldest},
	})
}
