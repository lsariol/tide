package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func fullEnv() map[string]string {
	return map[string]string{
		KeyDatabaseURL: "postgres://app@db/tide_db", KeyMigratorURL: "postgres://m@db/tide_db", KeyReaderURL: "postgres://r@db/tide_db",
		KeyVisitorKey: strings.Repeat("k", 64),
	}
}

func TestLoadEnvDefaults(t *testing.T) {
	e, err := LoadEnv(env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if e.AppEnv != "dev" || e.Addr != ":4040" || e.Version != "dev" || e.BlackboxURL != "http://blackbox-api:3190" || e.SonarURL != "http://sonar-api:2500" || e.ConfigPath != DefaultConfigPath || e.ConfigExplicit {
		t.Fatalf("defaults: %+v", e)
	}
	if _, err := LoadEnv(env(nil), true); err == nil {
		t.Fatal("database keys not required")
	}
	m := fullEnv()
	e, err = LoadEnv(env(m), true)
	if err != nil || len(e.VisitorKey) != 64 {
		t.Fatalf("full env: %v", err)
	}
}

func TestLoadEnvRefusals(t *testing.T) {
	cases := map[string]map[string]string{
		"bad app env":    {KeyAppEnv: "staging"},
		"short blackbox": {KeyBlackboxToken: "short"},
		"short sonar":    {KeySonarToken: "short"},
		"short hmac key": {KeyVisitorKey: "short"},
		"missing reader": {KeyReaderURL: ""},
	}
	for name, over := range cases {
		m := fullEnv()
		for k, v := range over {
			m[k] = v
		}
		_, err := LoadEnv(env(m), true)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		// Errors name the key and never echo a value.
		for k, v := range over {
			if v != "" && len(v) > 3 && strings.Contains(err.Error(), v) && k != KeyAppEnv {
				t.Errorf("%s: error repeats the value: %v", name, err)
			}
		}
	}
}

func TestParseEmptyAndStrict(t *testing.T) {
	f, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.Sessions.Inactivity != 15*time.Minute || f.Sessions.Extension != time.Hour || f.Storage.WarnGB != 4 || f.Storage.UrgentGB != 5 {
		t.Fatalf("defaults: %+v", f.Sessions)
	}
	if !f.Ignored("tide") || f.Ignored("example-site") {
		t.Fatal("ignore list")
	}
	if _, err := Parse([]byte("sesions:\n  inactivity: 10m\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
	if _, err := Parse([]byte("projectbyid: {}\n")); err == nil {
		t.Fatal("parsed field settable from the file")
	}
	if _, err := Parse([]byte("sessions:\n  inactivity: 10m\n  extension: 45m\n")); err != nil {
		t.Fatal(err)
	}
	if f.Hold {
		t.Fatal("hold is on by default")
	}
	if h, err := Parse([]byte("hold: true\n")); err != nil || !h.Hold {
		t.Fatalf("hold: %v %v", h.Hold, err)
	}
}

func TestValidateRefusals(t *testing.T) {
	cases := map[string]string{
		"version":          "version: 2\n",
		"start":            "historical_start: yesterday\n",
		"sessions":         "sessions:\n  inactivity: 30m\n  extension: 10m\n",
		"storage":          "storage:\n  warn_gb: 6\n  urgent_gb: 5\n",
		"batch":            "blackbox:\n  batch: 5000\n",
		"sonar interval":   "sonar:\n  poll_interval: 10s\n",
		"zone host":        "cloudflare:\n  zones: [{tag: z, hosts: [\"https://example.com\"]}]\n",
		"legacy trust":     "blackbox:\n  legacy:\n    - project: a\n      ip_trust: maybe\n",
		"legacy twice":     "blackbox:\n  legacy:\n    - project: a\n    - project: a\n",
		"legacy host":      "blackbox:\n  legacy:\n    - project: b\n      host: \"not a host\"\n",
		"exclusion":        "exclusions:\n  ips: [\"203.0.113.0/33\"]\n",
		"attribute":        "events:\n  attributes: [\"User-Email\"]\n",
		"access account":   "cloudflare:\n  access:\n    enabled: true\n",
		"security zones":   "cloudflare:\n  security:\n    enabled: true\n",
		"security spacing": "cloudflare:\n  zones: [{tag: z}]\n  security:\n    enabled: true\n    poll_interval: 10s\n",
		"edge zones":       "cloudflare:\n  edge:\n    enabled: true\n",
		"edge lookback":    "cloudflare:\n  zones: [{tag: z}]\n  edge:\n    enabled: true\n    lookback: 1000h\n",
		"edge limit":       "cloudflare:\n  zones: [{tag: z}]\n  edge:\n    enabled: true\n    limit: 20000\n",
		"zone twice":       "cloudflare:\n  zones: [{tag: z}, {tag: z}]\n",
		"old zones":        "cloudflare:\n  security:\n    zones: [{tag: z}]\n",
		"logpush":          "cloudflare:\n  logpush:\n    enabled: true\n",
		"merge":            "merge:\n  tolerance: 30s\n",
		"agents refresh":   "agents:\n  refresh_interval: 5m\n",
		"plain http api":   "cloudflare:\n  api_base: http://api.example.com\n  account_id: a\n  access:\n    enabled: true\n",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLegacyAndExclusions(t *testing.T) {
	f, err := Parse([]byte(`
blackbox:
  legacy:
    - project: example-web
      host: WWW.Example.com
exclusions:
  ips: ["198.51.100.20", "2001:db8::/32", "::ffff:192.0.2.1"]
cloudflare:
  zones: [{tag: z, hosts: [" Status.Example.com "]}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if f.Cloudflare.Zones[0].Hosts[0] != "status.example.com" {
		t.Errorf("zone host: %q", f.Cloudflare.Zones[0].Hosts[0])
	}
	if !f.Sonar.Enabled || f.Sonar.PollInterval != 5*time.Minute {
		t.Errorf("sonar defaults: %+v", f.Sonar)
	}
	l, ok := f.LegacyFor("example-web")
	if !ok || l.IPTrust != "unverified" || l.Host != "www.example.com" {
		t.Fatalf("legacy: %+v", l)
	}
	if len(f.ExcludedIPs) != 3 || f.ExcludedIPs[0].Bits() != 32 || f.ExcludedIPs[2].String() != "192.0.2.1/32" {
		t.Fatalf("exclusions: %v", f.ExcludedIPs)
	}
}

// TestRemovedKeysSayWhatReplacedThem checks a settings file from before Sonar's labels is refused with
// what to do, rather than as an unknown key.
func TestRemovedKeysSayWhatReplacedThem(t *testing.T) {
	for key, y := range map[string]string{
		"projects":         "projects:\n  - id: a\n    hosts: [a.example.com]\n",
		"discovery.hosts":  "discovery:\n  projects: true\n  hosts: false\n",
		"exclusions.hosts": "exclusions:\n  paths: [/healthz]\n  hosts: [tool.example.com]\n",
	} {
		_, err := Parse([]byte(y))
		if err == nil || !strings.Contains(err.Error(), key+" was removed in v0.1.4") || !strings.Contains(err.Error(), "delete it") {
			t.Errorf("%s: %v", key, err)
		}
	}
	if _, err := Parse([]byte("discovery:\n  projects: false\nexclusions:\n  paths: [/healthz]\n")); err != nil {
		t.Errorf("what stays: %v", err)
	}
}

func TestExampleFileParses(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "tide.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatalf("tide.example.yaml: %v", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.yaml")
	if _, err := Load(missing, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(missing, true); err == nil {
		t.Fatal("explicit missing file accepted")
	}
}
