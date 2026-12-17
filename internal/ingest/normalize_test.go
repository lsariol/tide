package ingest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
)

const testSettings = `
historical_start: 2026-01-01T00:00:00Z
projects:
  - id: personal-site
    aliases: [personal-web]
    hosts: [personal.example.com]
  - id: example-site
    aliases: [example-web]
    hosts: [www.example.com]
blackbox:
  legacy:
    - project: personal-web
      host: personal.example.com
    - project: trusted-web
      ip_trust: trusted
classification:
  background_paths: [/api/heartbeat]
exclusions:
  ips: [198.51.100.0/24]
events:
  attributes: [operation, outcome, duration_ms, user_email]
`

func testNormalizer(t *testing.T) *Normalizer {
	t.Helper()
	f, err := config.Parse([]byte(testSettings))
	if err != nil {
		t.Fatal(err)
	}
	return NewNormalizer(&f)
}

func str(s string) *string { return &s }

func rec(project string, msg string, attrs string) blackbox.Record {
	r := blackbox.Record{ID: 7, TS: time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC), Project: str(project), Service: "site",
		Container: project + "-site", Stream: "stdout", Level: "info", Message: msg}
	if attrs != "" {
		r.Attrs = json.RawMessage(attrs)
	}
	return r
}

func TestCanonicalHTTP(t *testing.T) {
	n := testNormalizer(t)
	r := rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","client_ip":"203.0.113.7",
		"host":"WWW.example.com:443","path":"/u/alice@example.com?q=secret","route":"/u/{name}","method":"get","status":200,
		"duration_ms":12,"outcome":"ok","content_type":"text/html; charset=utf-8","response_bytes":5120,"request_bytes":0,
		"referrer":"https://user:pw@personal.example.com/about?x=1","ray_id":"8C3F0B1E2A4D5F6E-AMS","user_agent":"Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
		"request_id":"req-1","event_id":"ev-1"}`)
	o, v, reason := n.Blackbox(r, "epoch-a")
	if v != Accepted {
		t.Fatalf("verdict %v %s", v, reason)
	}
	if o.Kind != domain.KindHTTP || o.Side != domain.SideOrigin || o.ExternalKey != "epoch-a:7" || o.Partition != "feed" {
		t.Fatalf("identity %+v", o)
	}
	if o.Host != "www.example.com" || o.Path != "/u/{id}" || o.Method != "GET" || *o.Status != 200 || o.ContentType != "text/html" {
		t.Fatalf("request %+v", o)
	}
	if o.Referrer != "https://personal.example.com/about" || o.RayID != "8c3f0b1e2a4d5f6e" || o.Trust != domain.TrustOrigin || o.IP.String() != "203.0.113.7" {
		t.Fatalf("context %+v", o)
	}
	if o.UAClass != "browser" || o.UABrowser != "firefox" || o.RequestID != "req-1" || o.Excluded != "" || o.ContentFP == "" {
		t.Fatalf("details %+v", o)
	}
	if o.UAToken != "" || o.UAVersion != domain.UARules {
		t.Fatalf("client %q %d", o.UAToken, o.UAVersion)
	}
}

func TestCanonicalAgent(t *testing.T) {
	n := testNormalizer(t)
	o, _, _ := n.Blackbox(rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","method":"GET","path":"/",
		"status":200,"client_ip":"203.0.113.9","user_agent":"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"}`), "e")
	if o.UAClass != domain.ClassAutomated || o.UAToken != "GPTBot" || o.Excluded != "" {
		t.Fatalf("agent %q %q %q", o.UAClass, o.UAToken, o.Excluded)
	}
	o, _, _ = n.Blackbox(rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","method":"GET","path":"/","status":200}`), "e")
	if o.UAClass != domain.ClassUnknown || o.UAVersion != domain.UARules {
		t.Fatalf("no User-Agent %q %d", o.UAClass, o.UAVersion)
	}
}

func TestCanonicalWithoutVerifiedIP(t *testing.T) {
	n := testNormalizer(t)
	o, v, _ := n.Blackbox(rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","method":"GET","path":"/","status":"200","ray_id":"8c3f0b1e2a4d5f6e"}`), "e")
	if v != Accepted || o.IP.IsValid() || o.RayID != "" || o.Trust != domain.TrustUnknown || *o.Status != 200 {
		t.Fatalf("%+v", o)
	}
	o, _, _ = n.Blackbox(rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","method":"GET","path":"/","monitor":true,"client_ip":"203.0.113.9"}`), "e")
	if o.Excluded != "monitor" {
		t.Fatalf("monitor: %q", o.Excluded)
	}
	o, _, _ = n.Blackbox(rec("example-web", "request", `{"schema_version":1,"event":"http","action":"request","method":"GET","path":"/","client_ip":"198.51.100.4"}`), "e")
	if o.Excluded != "address" {
		t.Fatalf("excluded address: %q", o.Excluded)
	}
}

func TestLegacyLines(t *testing.T) {
	n := testNormalizer(t)
	// Blackbox's text parser hands slog-text values over as strings.
	o, v, reason := n.Blackbox(rec("personal-web", "request", `{"component":"http","method":"GET","path":"/about","status":"200","duration_ms":"3","ip":"203.0.113.7"}`), "e")
	if v != Accepted || !o.Legacy || o.Host != "personal.example.com" || o.Trust != domain.TrustUnverified || *o.Status != 200 || *o.DurationMS != 3 || o.Outcome != "ok" {
		t.Fatalf("legacy %v %s %+v", v, reason, o)
	}
	o, v, _ = n.Blackbox(rec("trusted-web", "request", `{"component":"http","method":"GET","path":"/","status":503,"ip":"203.0.113.7"}`), "e")
	if v != Accepted || o.Trust != domain.TrustOrigin || o.Host != "" || o.Outcome != "error" {
		t.Fatalf("trusted legacy %+v", o)
	}
	if _, v, reason = n.Blackbox(rec("unlisted-web", "request", `{"component":"http","method":"GET","path":"/","status":200}`), "e"); v != Ignored || reason != "legacy_not_allowed" {
		t.Fatalf("unlisted: %v %s", v, reason)
	}
	if _, v, reason = n.Blackbox(rec("personal-web", "request", `{"component":"http","method":"GET","status":200}`), "e"); v != Malformed || reason != "legacy_missing_fields" {
		t.Fatalf("missing path: %v %s", v, reason)
	}
}

func TestCustomEvents(t *testing.T) {
	n := testNormalizer(t)
	o, v, _ := n.Blackbox(rec("example-web", "contact sent", `{"schema_version":1,"event":"contact","action":"submit","request_id":"req-1",
		"operation":"send","outcome":"ok","duration_ms":40,"user_email":"visitor@example.net","note":"free text","client_ip":"203.0.113.7"}`), "e")
	if v != Accepted || o.Kind != domain.KindCustom || o.EventName != "contact" || o.Action != "submit" || o.RequestID != "req-1" {
		t.Fatalf("custom %+v", o)
	}
	b, _ := json.Marshal(o.Attrs)
	if len(o.Attrs) != 4 || bytes.Contains(b, []byte("free text")) || o.IP.IsValid() {
		t.Fatalf("attrs %s ip %v", b, o.IP)
	}
	if _, v, reason := n.Blackbox(rec("example-web", "x", `{"schema_version":1,"event":"Bad Name","action":"x"}`), "e"); v != Malformed || reason != "invalid_event_name" {
		t.Fatalf("bad name: %v %s", v, reason)
	}
}

func TestBlackboxRefusals(t *testing.T) {
	n := testNormalizer(t)
	cases := []struct {
		r      blackbox.Record
		v      Verdict
		reason string
	}{
		{rec("tide", "request", `{}`), Ignored, "ignored_project"},
		{rec("example-web", "ready", `{"port":4040}`), Ignored, "not_an_event"},
		{rec("example-web", "plain text line", ""), Ignored, "not_an_event"},
		{rec("example-web", "x", `[1,2]`), Malformed, "attrs_not_an_object"},
		{rec("example-web", "x", `{"schema_version":2,"event":"http","action":"request"}`), Malformed, "unsupported_schema_version"},
		{rec("example-web", "x", `{"schema_version":"1","event":"http","action":"request"}`), Malformed, "unsupported_schema_version"},
		{rec("example-web", "x", `{"schema_version":1,"event":"http","action":"request","path":"/"}`), Malformed, "http_without_method"},
	}
	for _, c := range cases {
		if _, v, reason := n.Blackbox(c.r, "e"); v != c.v || reason != c.reason {
			t.Errorf("%s %s: got %v %s, want %v %s", c.r.Message, c.r.Attrs, v, reason, c.v, c.reason)
		}
	}
	old := rec("example-web", "request", `{}`)
	old.TS = time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC)
	if _, v, reason := n.Blackbox(old, "e"); v != Ignored || reason != "before_historical_start" {
		t.Errorf("old: %v %s", v, reason)
	}
	tr := rec("example-web", `{"schema_version":1,"event":"http","action":"requ`, "")
	tr.Truncated = true
	if _, v, reason := n.Blackbox(tr, "e"); v != Malformed || reason != "truncated_event" {
		t.Errorf("truncated: %v %s", v, reason)
	}
	dropped := rec("example-web", "request", "null")
	dropped.AttrsDropped = true
	if _, v, reason := n.Blackbox(dropped, "e"); v != Ignored || reason != "attrs_dropped" {
		t.Errorf("dropped: %v %s", v, reason)
	}
	// A nil project is a container outside compose.
	none := rec("", "request", `{}`)
	none.Project = nil
	if _, v, _ := n.Blackbox(none, "e"); v != Ignored {
		t.Errorf("no project: %v", v)
	}
}

func TestFeedFixturesNormalize(t *testing.T) {
	n := testNormalizer(t)
	for _, name := range []string{"first-page", "next-page"} {
		data, err := os.ReadFile(filepath.Join("..", "source", "blackbox", "testdata", "feed", "v1", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			Body struct{ Records []blackbox.Record } `json:"body"`
		}
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		for _, r := range f.Body.Records {
			if _, v, reason := n.Blackbox(r, "e"); v == Accepted {
				t.Errorf("%s record %d accepted (%s): the published fixtures hold no analytics events", name, r.ID, reason)
			}
		}
	}
}

func TestContentFingerprint(t *testing.T) {
	a := rec("example-web", "request", `{"a":1}`)
	b := a
	b.ID = 99
	if contentFingerprint(a) != contentFingerprint(b) {
		t.Fatal("the fingerprint depends on the feed id")
	}
	b.Message = "other"
	if contentFingerprint(a) == contentFingerprint(b) {
		t.Fatal("the fingerprint ignores the message")
	}
}

func TestNormRay(t *testing.T) {
	for in, want := range map[string]string{"8c3f0b1e2a4d5f6e": "8c3f0b1e2a4d5f6e", "8C3F0B1E2A4D5F6E-AMS": "8c3f0b1e2a4d5f6e", "short": "", "": "", "zzzzzzzzzzzzzzzz": ""} {
		if got := NormRay(in); got != want {
			t.Errorf("NormRay(%q) = %q", in, got)
		}
	}
}

func cfFixture(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "source", "cloudflare", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCloudflareNormalize(t *testing.T) {
	n := testNormalizer(t)
	var access struct{ Result []cloudflare.AccessEvent }
	_ = json.Unmarshal(cfFixture(t, "access-page-1.json"), &access)
	o, v, _ := n.Access(access.Result[0])
	if v != Accepted || o.Kind != domain.KindAuth || *o.AuthAllowed || o.Trust != domain.TrustEdge || o.Host != "admin.example.com" || o.RayID != "5b4a39281706f5e4" {
		t.Fatalf("access %+v", o)
	}
	o2, _, _ := n.Access(access.Result[0])
	if o.ExternalKey != o2.ExternalKey {
		t.Fatal("access key isn't deterministic")
	}
	o, _, _ = n.Access(access.Result[1])
	if o.Path != "/panel" || o.IP.String() != "2001:db8::7" {
		t.Fatalf("access path %+v", o)
	}
	if _, v, _ := n.Access(cloudflare.AccessEvent{}); v != Malformed {
		t.Fatal("access without time")
	}

	var sec struct {
		Data struct {
			Viewer struct {
				Zones []struct {
					Events []cloudflare.SecurityEvent `json:"firewallEventsAdaptive"`
				}
			}
		}
	}
	_ = json.Unmarshal(cfFixture(t, "security-events.json"), &sec)
	e := sec.Data.Viewer.Zones[0].Events[0]
	o, v, _ = n.Security("zone-1", e)
	if v != Accepted || o.Kind != domain.KindSecurity || o.SampleInterval != 10 || o.Path != "/wp-login.php" || *o.Status != 403 || o.Partition != "zone-1" {
		t.Fatalf("security %+v", o)
	}
	e.SampleInterval = 0
	if o, _, _ = n.Security("zone-1", e); o.SampleInterval != 1 {
		t.Fatal("sample interval floor")
	}

	if o.UAClass != domain.ClassBrowser || o.UAVersion != domain.UARules {
		t.Fatalf("security client %q %d", o.UAClass, o.UAVersion)
	}
	o, _, _ = n.Access(access.Result[0])
	if o.UAClass != domain.ClassUnknown || o.UAVersion != domain.UARules {
		t.Fatalf("access client %q %d", o.UAClass, o.UAVersion)
	}
}
