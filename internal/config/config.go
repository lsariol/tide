// Package config reads Tide's environment (deployment and secrets) and its YAML file (everything else).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultConfigPath is where the compose file mounts the settings file.
const DefaultConfigPath = "/etc/tide/tide.yaml"

// MinSecretLength is the shortest token or key Tide accepts.
const MinSecretLength = 32

// Env is what the deployment injects: addresses, connection strings and secrets.
type Env struct {
	AppEnv      string // dev or prod
	Addr        string
	Version     string
	DatabaseURL string // tide_app
	MigratorURL string // tide_migrator
	ReaderURL   string // tide_reader
	BlackboxURL string
	// BlackboxToken is Tide's feed:read and status:read token for Blackbox; empty turns the source off.
	BlackboxToken string
	SonarURL      string
	// SonarToken is Tide's monitor:read token for Sonar's project metadata; empty turns the sync off.
	SonarToken               string
	VisitorKey               []byte
	CloudflareAccessToken    string
	CloudflareAnalyticsToken string
	ConfigPath               string
	ConfigExplicit           bool // TIDE_CONFIG was set, so a missing file is an error
}

// Key names, in one place for errors and docs.
const (
	KeyAppEnv          = "APP_ENV"
	KeyAddr            = "TIDE_ADDR"
	KeyVersion         = "TIDE_VERSION"
	KeyDatabaseURL     = "TIDE_DATABASE_URL"
	KeyMigratorURL     = "TIDE_DATABASE_MIGRATOR_URL"
	KeyReaderURL       = "TIDE_DATABASE_READER_URL"
	KeyBlackboxURL     = "TIDE_BLACKBOX_URL"
	KeyBlackboxToken   = "SHARED_BLACKBOX_TIDE_TOKEN"
	KeySonarURL        = "TIDE_SONAR_URL"
	KeySonarToken      = "SHARED_SONAR_TIDE_TOKEN"
	KeyVistaToken      = "SHARED_TIDE_VISTA_TOKEN"
	KeySonarConsumer   = "SHARED_TIDE_SONAR_TOKEN" // Sonar's token for Tide's API, the other way round
	KeyVisitorKey      = "TIDE_VISITOR_HMAC_SECRET"
	KeyCFAccessToken   = "TIDE_CLOUDFLARE_ACCESS_TOKEN"
	KeyCFAnalyticToken = "TIDE_CLOUDFLARE_ANALYTICS_TOKEN"
	KeyConfig          = "TIDE_CONFIG"
)

// LoadEnv reads the environment; needDB is false for commands that don't touch the database.
func LoadEnv(getenv func(string) string, needDB bool) (Env, error) {
	e := Env{
		AppEnv:                   strings.TrimSpace(getenv(KeyAppEnv)),
		Addr:                     strings.TrimSpace(getenv(KeyAddr)),
		Version:                  strings.TrimSpace(getenv(KeyVersion)),
		DatabaseURL:              strings.TrimSpace(getenv(KeyDatabaseURL)),
		MigratorURL:              strings.TrimSpace(getenv(KeyMigratorURL)),
		ReaderURL:                strings.TrimSpace(getenv(KeyReaderURL)),
		BlackboxURL:              strings.TrimRight(strings.TrimSpace(getenv(KeyBlackboxURL)), "/"),
		BlackboxToken:            strings.TrimSpace(getenv(KeyBlackboxToken)),
		SonarURL:                 strings.TrimRight(strings.TrimSpace(getenv(KeySonarURL)), "/"),
		SonarToken:               strings.TrimSpace(getenv(KeySonarToken)),
		CloudflareAccessToken:    strings.TrimSpace(getenv(KeyCFAccessToken)),
		CloudflareAnalyticsToken: strings.TrimSpace(getenv(KeyCFAnalyticToken)),
		ConfigPath:               strings.TrimSpace(getenv(KeyConfig)),
	}
	if e.AppEnv == "" {
		e.AppEnv = "dev"
	}
	if e.AppEnv != "dev" && e.AppEnv != "prod" {
		return e, fmt.Errorf("config: %s is %q; set it to dev or prod", KeyAppEnv, e.AppEnv)
	}
	if e.Addr == "" {
		e.Addr = ":4040"
	}
	if e.Version == "" {
		e.Version = "dev"
	}
	if e.BlackboxURL == "" {
		e.BlackboxURL = "http://blackbox-api:3190"
	}
	if e.SonarURL == "" {
		e.SonarURL = "http://sonar-api:2500"
	}
	if e.ConfigPath == "" {
		e.ConfigPath = DefaultConfigPath
	} else {
		e.ConfigExplicit = true
	}
	if e.BlackboxToken != "" && len(e.BlackboxToken) < MinSecretLength {
		return e, fmt.Errorf("config: %s is %d characters; Blackbox refuses tokens under %d, so check the value in Cove", KeyBlackboxToken, len(e.BlackboxToken), MinSecretLength)
	}
	if e.SonarToken != "" && len(e.SonarToken) < MinSecretLength {
		return e, fmt.Errorf("config: %s is %d characters; Sonar refuses tokens under %d, so check the value in Cove", KeySonarToken, len(e.SonarToken), MinSecretLength)
	}
	if !needDB {
		return e, nil
	}
	for key, v := range map[string]string{KeyDatabaseURL: e.DatabaseURL, KeyMigratorURL: e.MigratorURL, KeyReaderURL: e.ReaderURL} {
		if v == "" {
			return e, fmt.Errorf("config: %s isn't set: it's the connection string for Tide's database role, from Cove", key)
		}
	}
	key := strings.TrimSpace(getenv(KeyVisitorKey))
	if len(key) < MinSecretLength {
		return e, fmt.Errorf("config: %s is %d characters; it needs at least %d: generate one in Cove (generate %s 64). Changing it later changes every visitor ID", KeyVisitorKey, len(key), MinSecretLength, KeyVisitorKey)
	}
	e.VisitorKey = []byte(key)
	return e, nil
}

// File is the YAML settings file. Every field has a default, so an empty file is valid.
type File struct {
	Version int `yaml:"version"`
	// Hold starts Tide with no ingestion and every /v1 answer refused, so a restore can be cleaned before anyone reads it.
	Hold            bool           `yaml:"hold"`
	HistoricalStart string         `yaml:"historical_start"`
	Sessions        Sessions       `yaml:"sessions"`
	Storage         Storage        `yaml:"storage"`
	Blackbox        Blackbox       `yaml:"blackbox"`
	Sonar           Sonar          `yaml:"sonar"`
	Discovery       Discovery      `yaml:"discovery"`
	IgnoreProjects  []string       `yaml:"ignore_projects"`
	Exclusions      Exclusions     `yaml:"exclusions"`
	Classification  Classification `yaml:"classification"`
	Events          Events         `yaml:"events"`
	Agents          Agents         `yaml:"agents"`
	Cloudflare      Cloudflare     `yaml:"cloudflare"`

	// Parsed values, filled by Validate.
	Start       time.Time      `yaml:"-"`
	ExcludedIPs []netip.Prefix `yaml:"-"`
}

// Sessions are the inference thresholds; both are inclusive.
type Sessions struct {
	Inactivity time.Duration `yaml:"inactivity"`
	Extension  time.Duration `yaml:"extension"`
}

// Storage are the database size warnings, in decimal gigabytes.
type Storage struct {
	WarnGB   float64       `yaml:"warn_gb"`
	UrgentGB float64       `yaml:"urgent_gb"`
	Sample   time.Duration `yaml:"sample_interval"`
}

// Blackbox is the log feed source.
type Blackbox struct {
	Enabled         bool          `yaml:"enabled"`
	PollInterval    time.Duration `yaml:"poll_interval"`
	Batch           int           `yaml:"batch"`
	GapPollInterval time.Duration `yaml:"gap_poll_interval"`
	GapOverlap      time.Duration `yaml:"gap_overlap"`
	RetryMin        time.Duration `yaml:"retry_min"`
	RetryMax        time.Duration `yaml:"retry_max"`
	// History reads the feed once from its oldest line to classify stored requests by the User-Agent they carried.
	History bool     `yaml:"history"`
	Legacy  []Legacy `yaml:"legacy"`
}

// Legacy allows one compose project's hand-written request lines (component=http, msg=request).
type Legacy struct {
	Project string `yaml:"project"` // the compose project, as Blackbox stores it
	Host    string `yaml:"host"`    // its one approved host name, or empty for none
	IPTrust string `yaml:"ip_trust"`
}

// Sonar is where project hostnames and analytics policies come from: each service's labels.
type Sonar struct {
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"poll_interval"`
}

// Discovery adds the compose projects Tide sees in Blackbox's lines as projects.
type Discovery struct {
	Projects bool `yaml:"projects"`
}

// Exclusions keep requests out of visitor statistics; they're stored, marked, and never associated.
type Exclusions struct {
	IPs        []string `yaml:"ips"`
	UserAgents []string `yaml:"user_agents"`
	Paths      []string `yaml:"paths"`
}

// Classification decides static assets, background requests and legacy page paths.
type Classification struct {
	StaticPrefixes   []string `yaml:"static_prefixes"`
	StaticExtensions []string `yaml:"static_extensions"`
	BackgroundPaths  []string `yaml:"background_paths"`
	APIPrefixes      []string `yaml:"api_prefixes"`
}

// Events bounds what Tide keeps from custom canonical events.
type Events struct {
	Attributes []string `yaml:"attributes"` // the attribute names kept, if their values are plain and short
}

// Agents is how Tide checks the identity automated clients declare.
type Agents struct {
	// Verify fetches the address lists AI and search operators publish, to tell real agents from impersonators.
	Verify          bool          `yaml:"verify"`
	RefreshInterval time.Duration `yaml:"refresh_interval"`
}

// Cloudflare holds the optional sources, each off until enabled.
type Cloudflare struct {
	APIBase   string `yaml:"api_base"`
	AccountID string `yaml:"account_id"`
	// Zones are the zones the GraphQL sources read, shared by security and edge.
	Zones []Zone `yaml:"zones"`
	// MinSpacing spaces every GraphQL call, which security and edge share one quota for.
	MinSpacing time.Duration `yaml:"min_spacing"`
	Access     Access        `yaml:"access"`
	Security   Security      `yaml:"security"`
	Edge       Edge          `yaml:"edge"`
}

// Access is Cloudflare Access authentication logs.
type Access struct {
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"poll_interval"`
	Window       time.Duration `yaml:"window"`
	Overlap      time.Duration `yaml:"overlap"`
	Lag          time.Duration `yaml:"lag"`
	PerPage      int           `yaml:"per_page"`
	MaxPages     int           `yaml:"max_pages"`
	Lookback     time.Duration `yaml:"lookback"`
}

// Security is sampled WAF security events from the GraphQL API.
type Security struct {
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"poll_interval"`
	Window       time.Duration `yaml:"window"`
	Overlap      time.Duration `yaml:"overlap"`
	Lag          time.Duration `yaml:"lag"`
	Limit        int           `yaml:"limit"`
	Lookback     time.Duration `yaml:"lookback"`
}

// Edge is hourly request estimates from Cloudflare's sampled HTTP analytics, including cached requests.
type Edge struct {
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"poll_interval"`
	Window       time.Duration `yaml:"window"`
	Overlap      time.Duration `yaml:"overlap"`
	Limit        int           `yaml:"limit"`
	Lookback     time.Duration `yaml:"lookback"`
}

// Zone is one Cloudflare zone and the hosts it serves.
type Zone struct {
	Tag   string   `yaml:"tag"`
	Hosts []string `yaml:"hosts"`
}

// Default is the settings with nothing in the file.
func Default() File {
	return File{
		Version:  1,
		Sessions: Sessions{Inactivity: 15 * time.Minute, Extension: 60 * time.Minute},
		Storage:  Storage{WarnGB: 4, UrgentGB: 5, Sample: time.Hour},
		Blackbox: Blackbox{Enabled: true, PollInterval: 5 * time.Second, Batch: 1000, GapPollInterval: 5 * time.Minute,
			GapOverlap: 24 * time.Hour, RetryMin: time.Second, RetryMax: time.Minute, History: true},
		Sonar:          Sonar{Enabled: true, PollInterval: 5 * time.Minute},
		Discovery:      Discovery{Projects: true},
		IgnoreProjects: []string{"tide", "blackbox", "sonar", "vista", "cove", "lighthouse", "sparkdb", "cloudflared"},
		Exclusions:     Exclusions{UserAgents: []string{"Sonar/"}, Paths: []string{"/healthz", "/readyz"}},
		Classification: Classification{
			StaticPrefixes:   []string{"/static/", "/assets/"},
			StaticExtensions: []string{".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".txt", ".xml", ".webmanifest", ".json", ".pdf", ".mp4", ".webm"},
			APIPrefixes:      []string{"/api/"},
		},
		Events: Events{Attributes: []string{"operation", "outcome", "duration_ms"}},
		Agents: Agents{Verify: true, RefreshInterval: 24 * time.Hour},
		Cloudflare: Cloudflare{
			APIBase:    "https://api.cloudflare.com/client/v4",
			MinSpacing: 1100 * time.Millisecond,
			Access: Access{PollInterval: 60 * time.Second, Window: time.Hour, Overlap: 10 * time.Minute, Lag: time.Minute,
				PerPage: 1000, MaxPages: 50, Lookback: 7 * 24 * time.Hour},
			Security: Security{PollInterval: 2 * time.Minute, Window: time.Hour, Overlap: 10 * time.Minute, Lag: 2 * time.Minute,
				Limit: 1000, Lookback: 30 * 24 * time.Hour},
			Edge: Edge{PollInterval: 15 * time.Minute, Window: 24 * time.Hour, Overlap: 3 * time.Hour, Limit: 10000,
				Lookback: 29 * 24 * time.Hour},
		},
	}
}

// Load reads the file at path over the defaults; a missing file is fine unless required.
func Load(path string, required bool) (File, error) {
	f := Default()
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && !required:
		return f, f.Validate()
	case err != nil:
		return f, fmt.Errorf("config: reading %s: %w (TIDE_CONFIG names the file)", path, err)
	}
	return Parse(data)
}

// removed are keys earlier versions read, with what replaced them.
var removed = []struct{ path, why string }{
	{"projects", "project hostnames and IDs now come from each service's labels, through Sonar"},
	{"discovery.hosts", "hostnames now come from each service's labels, through Sonar"},
	{"exclusions.hosts", "a service labelled com.mobasity.analytics: operational-only is left out instead"},
}

// Parse reads YAML over the defaults, refusing unknown keys, then validates.
func Parse(data []byte) (File, error) {
	f := Default()
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err == nil {
		for _, r := range removed {
			parent, key, nested := strings.Cut(r.path, ".")
			m := raw
			if nested {
				m, _ = raw[parent].(map[string]any)
			} else {
				key = parent
			}
			if _, ok := m[key]; ok {
				return f, fmt.Errorf("config: %s was removed in v0.1.4: %s; delete it from the settings file", r.path, r.why)
			}
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return f, fmt.Errorf("config: the settings file: %w", err)
	}
	return f, f.Validate()
}

var (
	hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	attrPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Validate checks every value and fills the parsed fields.
func (f *File) Validate() error {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if f.Version != 1 {
		bad("version is %d; this Tide reads version 1", f.Version)
	}
	f.Start = time.Time{}
	if f.HistoricalStart != "" {
		t, err := time.Parse(time.RFC3339, f.HistoricalStart)
		if err != nil {
			bad("historical_start must be an RFC 3339 time, such as 2026-01-01T00:00:00Z")
		}
		f.Start = t.UTC()
	}
	if f.Sessions.Inactivity <= 0 || f.Sessions.Extension < f.Sessions.Inactivity || f.Sessions.Extension > 24*time.Hour {
		bad("sessions: inactivity must be above 0 and extension at least inactivity and at most 24h")
	}
	if f.Storage.WarnGB <= 0 || f.Storage.UrgentGB < f.Storage.WarnGB {
		bad("storage: warn_gb must be above 0 and urgent_gb at least warn_gb")
	}
	if f.Storage.Sample < time.Minute {
		bad("storage: sample_interval must be at least 1m")
	}
	b := f.Blackbox
	if b.PollInterval < time.Second || b.PollInterval > 5*time.Minute {
		bad("blackbox: poll_interval must be from 1s to 5m")
	}
	if b.Batch < 1 || b.Batch > 1000 {
		bad("blackbox: batch must be from 1 to 1000, Blackbox's page limit")
	}
	if b.GapPollInterval < time.Minute || b.GapOverlap < b.GapPollInterval {
		bad("blackbox: gap_poll_interval must be at least 1m and gap_overlap at least gap_poll_interval")
	}
	if b.RetryMin <= 0 || b.RetryMax < b.RetryMin {
		bad("blackbox: retry_min must be above 0 and retry_max at least retry_min")
	}

	if f.Sonar.Enabled && (f.Sonar.PollInterval < time.Minute || f.Sonar.PollInterval > time.Hour) {
		bad("sonar: poll_interval must be from 1m to 1h")
	}
	seenLegacy := map[string]bool{}
	for i := range f.Blackbox.Legacy {
		l := &f.Blackbox.Legacy[i]
		if l.Project == "" || seenLegacy[l.Project] {
			bad("blackbox.legacy: each entry needs a project, listed once")
		}
		seenLegacy[l.Project] = true
		l.Host = strings.ToLower(l.Host)
		if l.Host != "" && !hostPattern.MatchString(l.Host) {
			bad("blackbox.legacy: %s's host %q isn't a host name", l.Project, l.Host)
		}
		switch l.IPTrust {
		case "":
			l.IPTrust = "unverified"
		case "unverified", "trusted":
		default:
			bad("blackbox.legacy: %s's ip_trust must be unverified or trusted", l.Project)
		}
	}
	f.ExcludedIPs = nil
	for _, s := range f.Exclusions.IPs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				bad("exclusions: %q isn't an address or a range", s)
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		f.ExcludedIPs = append(f.ExcludedIPs, p.Masked())
	}
	for _, a := range f.Events.Attributes {
		if !attrPattern.MatchString(a) {
			bad("events: attribute %q must be lowercase snake_case", a)
		}
	}
	if f.Agents.Verify && f.Agents.RefreshInterval < time.Hour {
		bad("agents: refresh_interval must be at least 1h")
	}

	cf := f.Cloudflare
	if (cf.Access.Enabled || cf.Security.Enabled || cf.Edge.Enabled) && !strings.HasPrefix(cf.APIBase, "https://") && !strings.HasPrefix(cf.APIBase, "http://127.0.0.1") {
		bad("cloudflare: api_base must be https")
	}
	if cf.Access.Enabled {
		if cf.AccountID == "" {
			bad("cloudflare.access: needs cloudflare.account_id")
		}
		a := cf.Access
		if a.PollInterval < 10*time.Second || a.Window < time.Minute || a.Overlap < 0 || a.Overlap >= a.Window || a.PerPage < 1 || a.PerPage > 1000 || a.MaxPages < 1 {
			bad("cloudflare.access: poll_interval at least 10s, window at least 1m, overlap below window, per_page 1 to 1000, max_pages at least 1")
		}
	}
	if (cf.Security.Enabled || cf.Edge.Enabled) && len(cf.Zones) == 0 {
		bad("cloudflare: security and edge need at least one entry in cloudflare.zones")
	}
	seenZone := map[string]bool{}
	for i, z := range cf.Zones {
		if z.Tag == "" || seenZone[z.Tag] {
			bad("cloudflare.zones: each zone needs its tag, listed once")
		}
		seenZone[z.Tag] = true
		for j, h := range z.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if !hostPattern.MatchString(h) {
				bad("cloudflare.zones: %s's host %q isn't a host name", z.Tag, h)
			}
			f.Cloudflare.Zones[i].Hosts[j] = h
		}
	}
	if cf.MinSpacing < 0 || cf.MinSpacing > time.Minute {
		bad("cloudflare: min_spacing must be from 0 to 1m")
	}
	if cf.Security.Enabled {
		s := cf.Security
		if s.PollInterval < time.Minute || s.PollInterval > 5*time.Minute {
			bad("cloudflare.security: poll_interval must be from 1m to 5m")
		}
		if s.Window < time.Minute || s.Overlap < 0 || s.Overlap >= s.Window || s.Limit < 1 || s.Limit > 10000 {
			bad("cloudflare.security: window at least 1m, overlap below window, limit 1 to 10000")
		}
	}
	if cf.Edge.Enabled {
		e := cf.Edge
		if e.PollInterval < 5*time.Minute || e.PollInterval > time.Hour {
			bad("cloudflare.edge: poll_interval must be from 5m to 1h")
		}
		if e.Window < time.Hour || e.Window > 30*24*time.Hour || e.Overlap < time.Hour || e.Overlap > 24*time.Hour {
			bad("cloudflare.edge: window must be from 1h to 720h, overlap from 1h to 24h")
		}
		if e.Limit < 100 || e.Limit > 10000 {
			bad("cloudflare.edge: limit must be from 100 to 10000")
		}
		if e.Lookback < time.Hour || e.Lookback > 30*24*time.Hour {
			bad("cloudflare.edge: lookback must be from 1h to 720h; Cloudflare keeps about 31 days")
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("config: %s", strings.Join(problems, "; "))
	}
	return nil
}

// LegacyFor returns the legacy entry for a compose project, if allowed.
func (f *File) LegacyFor(project string) (Legacy, bool) {
	for _, l := range f.Blackbox.Legacy {
		if l.Project == project {
			return l, true
		}
	}
	return Legacy{}, false
}

// Ignored reports a compose project whose lines Tide never reads, such as its own.
func (f *File) Ignored(project string) bool {
	for _, p := range f.IgnoreProjects {
		if p == project {
			return true
		}
	}
	return false
}
