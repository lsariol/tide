// Package analytics computes Tide's fixed statistics on demand with bounded read-only SQL.
// Its types are the API's response schema, version 1.
package analytics

import "time"

// SchemaVersion is the response schema's version; it changes only with a new /vN/ path.
const SchemaVersion = 1

// Envelope wraps every analytical answer.
type Envelope struct {
	Schema      int       `json:"schema_version"`
	Data        any       `json:"data"`
	Range       *Range    `json:"range"`
	Coverage    Coverage  `json:"coverage"`
	GeneratedAt time.Time `json:"generated_at"`
}

// Range is the half-open UTC interval [from, to).
type Range struct {
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Bucket string    `json:"bucket,omitempty"`
}

// Coverage says how complete an answer is. State is one of complete_within_observed_scope,
// partial, sampled, unknown, disabled or stale.
type Coverage struct {
	State   string           `json:"state" enum:"complete_within_observed_scope|partial|sampled|unknown|disabled|stale"`
	Sources []SourceCoverage `json:"sources"`
	Gaps    []GapInfo        `json:"gaps"`
	Notes   []string         `json:"notes"`
}

// SourceCoverage is one source partition as it bears on an answer.
type SourceCoverage struct {
	Source        string     `json:"source"`
	Partition     string     `json:"partition"`
	Capability    string     `json:"capability" enum:"full_within_scope|observed|sampled|disabled"`
	State         string     `json:"state" enum:"ok|degraded|stale|unknown|disabled"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	NewestEventAt *time.Time `json:"newest_event_at"`
	Note          string     `json:"note,omitempty"`
}

// GapInfo is a known or possible loss overlapping the range.
type GapInfo struct {
	Source    string     `json:"source"`
	Kind      string     `json:"kind"`
	Container *string    `json:"container"`
	From      *time.Time `json:"from"`
	To        *time.Time `json:"to"`
	Detail    string     `json:"detail"`
}

// Change compares a value with the previous period of the same length; null when that was zero or unknown.
type Change struct {
	Current  int64    `json:"current"`
	Previous *int64   `json:"previous"`
	Ratio    *float64 `json:"change_ratio"`
}

// VisitorCount is distinct visitors within one 90-day window, or visitor-windows across several.
type VisitorCount struct {
	Value   int64           `json:"value"`
	Unit    string          `json:"unit"` // visitors or visitor_windows
	Windows []WindowVisitor `json:"windows"`
}

// WindowVisitor is one 90-day window's distinct visitors within the range.
type WindowVisitor struct {
	Epoch    int64     `json:"window"`
	Start    time.Time `json:"window_start"`
	End      time.Time `json:"window_end"`
	Visitors int64     `json:"visitors"`
}

// Overview is the ecosystem summary.
type Overview struct {
	Requests      Change         `json:"requests"`
	PageViews     Change         `json:"page_views"`
	Visitors      VisitorCount   `json:"visitors"`
	Sessions      Change         `json:"sessions_started"`
	Unassociated  int64          `json:"requests_without_visitor"`
	Excluded      int64          `json:"requests_excluded"`
	ServerErrors  int64          `json:"responses_5xx"`
	ClientErrors  int64          `json:"responses_4xx"`
	AuthDecisions int64          `json:"auth_decisions"`
	SecurityEvts  int64          `json:"security_events_sampled"`
	TopProjects   []ProjectStats `json:"top_projects"`
	TopReferrers  []NamedCount   `json:"top_referrers"`
	Trend         []Bucket       `json:"trend"`
}

// Bucket is one time bucket. Values are null before Tide had any observation.
type Bucket struct {
	Start     time.Time `json:"start"`
	Requests  *int64    `json:"requests"`
	PageViews *int64    `json:"page_views"`
	Visitors  *int64    `json:"visitors"`
	Sessions  *int64    `json:"sessions_started"`
	Errors4xx *int64    `json:"responses_4xx"`
	Errors5xx *int64    `json:"responses_5xx"`
}

// NamedCount is a label and how many.
type NamedCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Traffic is requests over time and their breakdowns.
type Traffic struct {
	Buckets  []Bucket     `json:"buckets"`
	Methods  []NamedCount `json:"methods"`
	Statuses []NamedCount `json:"status_classes"`
	BySource SourceSplit  `json:"by_source"`
	Latency  Latency      `json:"origin_latency_ms"`
	Bytes    Bytes        `json:"response_bytes"`
	Audience Audience     `json:"audience"`
	Routes   []RouteStats `json:"top_routes"`
}

// SourceSplit counts canonical requests by which sides observed them; overlaps are never summed.
type SourceSplit struct {
	OriginOnly int64 `json:"origin_only"`
	EdgeOnly   int64 `json:"edge_only"`
	Merged     int64 `json:"edge_and_origin"`
	Ambiguous  int64 `json:"ambiguous_unmerged"`
	Legacy     int64 `json:"legacy_lines"`
}

// Latency is origin time percentiles, null without samples.
type Latency struct {
	Samples int64    `json:"samples"`
	P50     *float64 `json:"p50"`
	P95     *float64 `json:"p95"`
	P99     *float64 `json:"p99"`
}

// Bytes are body bytes as each side measured them; they're different measurements, not to be added.
type Bytes struct {
	Origin        *int64 `json:"origin_observed"`
	OriginSamples int64  `json:"origin_samples"`
	Edge          *int64 `json:"edge_observed"`
	EdgeSamples   int64  `json:"edge_samples"`
}

// Audience is coarse client categories; nothing finer is kept.
type Audience struct {
	Classes   []NamedCount `json:"client_classes"`
	Browsers  []NamedCount `json:"browsers"`
	Systems   []NamedCount `json:"operating_systems"`
	Countries []NamedCount `json:"countries"`
}

// RouteStats is one path or route template.
type RouteStats struct {
	Project   *string `json:"project"`
	Host      *string `json:"host"`
	Path      string  `json:"path"`
	Requests  int64   `json:"requests"`
	PageViews int64   `json:"page_views"`
}

// Project is a stable project with its names, hosts and services.
type Project struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Origin   string    `json:"origin"`
	Aliases  []string  `json:"aliases"`
	Hosts    []string  `json:"hosts"`
	Services []string  `json:"services"`
	Created  time.Time `json:"created_at"`
}

// ProjectStats is a project's counts in the range.
type ProjectStats struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Requests  int64  `json:"requests"`
	PageViews int64  `json:"page_views"`
	Visitors  int64  `json:"visitors"`
	Sessions  int64  `json:"sessions_started"`
	Errors5xx int64  `json:"responses_5xx"`
}

// ProjectSummary is one project in the list, with its counts for the range.
type ProjectSummary struct {
	Project Project      `json:"project"`
	Stats   ProjectStats `json:"stats"`
}

// ProjectDetail is one project with its statistics.
type ProjectDetail struct {
	Project Project      `json:"project"`
	Stats   ProjectStats `json:"stats"`
	Metrics Traffic      `json:"traffic"`
	Events  []NamedCount `json:"custom_events"`
}

// Visitor is a visitor's summary under its opaque label.
type Visitor struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Window    int64     `json:"window"`
	WindowEnd time.Time `json:"window_end"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Events    int64     `json:"events"`
	PageViews int64     `json:"page_views"`
	Sessions  int64     `json:"sessions"`
	Projects  []string  `json:"projects"`
	Client    Client    `json:"client"`
}

// Client is a visitor's coarse client, when observed.
type Client struct {
	Class   *string `json:"class"`
	Browser *string `json:"browser"`
	OS      *string `json:"os"`
	Country *string `json:"country"`
}

// VisitorDetail adds the observed addresses, for consumers with visitor:detail.
type VisitorDetail struct {
	Visitor
	Addresses []Address        `json:"addresses"`
	Sessions  []SessionSummary `json:"recent_sessions"`
	Note      string           `json:"note"`
}

// Address is an observed client address of a visitor.
type Address struct {
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// SessionSummary is an inferred session.
type SessionSummary struct {
	ID           string    `json:"id"`
	VisitorID    string    `json:"visitor_id"`
	VisitorLabel string    `json:"visitor_label"`
	Start        time.Time `json:"started_at"`
	End          time.Time `json:"ended_at"`
	DurationS    int64     `json:"observed_duration_s"`
	Events       int64     `json:"events"`
	PageViews    int64     `json:"page_views"`
	Returning    bool      `json:"returning"`
	Entry        Page      `json:"entry"`
	Exit         Page      `json:"exit"`
	Referrer     *string   `json:"referrer"`
	Projects     []string  `json:"projects"`
}

// Page is a host and path in a project.
type Page struct {
	Project *string `json:"project"`
	Host    *string `json:"host"`
	Path    *string `json:"path"`
}

// SessionDetail is a session's ordered timeline and its transitions.
type SessionDetail struct {
	Session     SessionSummary `json:"session"`
	Timeline    []Event        `json:"timeline"`
	Transitions []Step         `json:"transitions"`
}

// Step is a move between pages of a session, with its evidence.
type Step struct {
	From     Page   `json:"from"`
	To       Page   `json:"to"`
	Evidence string `json:"evidence"` // observed_referrer or inferred_chronology
}

// Event is a safe normalized event; addresses never appear.
type Event struct {
	ID            string    `json:"id"`
	Time          time.Time `json:"time"`
	Kind          string    `json:"kind"`
	Event         *string   `json:"event"`
	Action        *string   `json:"action"`
	Project       *string   `json:"project"`
	Service       *string   `json:"service"`
	Host          *string   `json:"host"`
	Method        *string   `json:"method"`
	Path          *string   `json:"path"`
	Route         *string   `json:"route"`
	Status        *int      `json:"status"`
	OriginStatus  *int      `json:"origin_status"`
	EdgeStatus    *int      `json:"edge_status"`
	DurationMS    *int64    `json:"origin_duration_ms"`
	ContentType   *string   `json:"content_type"`
	PageView      bool      `json:"page_view"`
	PageViewBasis *string   `json:"page_view_basis"`
	Meaningful    bool      `json:"meaningful"`
	Background    bool      `json:"background"`
	Static        bool      `json:"static"`
	Excluded      *string   `json:"excluded"`
	Referrer      *string   `json:"referrer"`
	Evidence      *string   `json:"referrer_evidence"`
	Sampled       bool      `json:"sampled"`
	SampleRate    *int      `json:"sample_interval"`
	SecAction     *string   `json:"security_action"`
	AuthAllowed   *bool     `json:"auth_allowed"`
	Merge         string    `json:"merge_state"`
	Trust         string    `json:"ip_trust"`
	TrustConflict bool      `json:"ip_conflict"`
	VisitorID     *string   `json:"visitor_id"`
	VisitorLabel  *string   `json:"visitor_label"`
	SessionID     *string   `json:"session_id"`
	RelatedID     *string   `json:"related_event_id"`
	Attrs         any       `json:"attributes"`
	Sources       []string  `json:"sources"`
	Refs          []Ref     `json:"refs"`
}

// Ref is a link to the source record; Blackbox keeps its lines 30 days.
type Ref struct {
	Source        string  `json:"source"`
	BlackboxID    *int64  `json:"blackbox_id"`
	BlackboxEpoch *string `json:"blackbox_epoch"`
	Retained      *bool   `json:"likely_retained"`
}

// List is one page of results with an opaque cursor for the next.
type List[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// Referrals are where sessions came from.
type Referrals struct {
	External      []NamedCount   `json:"external_referrers"`
	Internal      []NamedCount   `json:"internal_referrers"`
	DirectUnknown int64          `json:"direct_or_unknown_sessions"`
	Landing       []LandingStats `json:"landing_pages"`
}

// LandingStats is an entry page.
type LandingStats struct {
	Page     Page  `json:"page"`
	Sessions int64 `json:"sessions"`
}

// Transitions are directed moves between projects or hosts within sessions.
type Transitions struct {
	Flows   []Flow    `json:"flows"`
	Overlap []Overlap `json:"visitor_overlap"`
}

// Flow is one directed move, split by its evidence.
type Flow struct {
	FromProject *string `json:"from_project"`
	FromHost    *string `json:"from_host"`
	ToProject   *string `json:"to_project"`
	ToHost      *string `json:"to_host"`
	Total       int64   `json:"total"`
	Observed    int64   `json:"observed_referrer"`
	Inferred    int64   `json:"inferred_chronology"`
}

// Overlap is visitors seen on both projects within the same 90-day window.
type Overlap struct {
	A        string `json:"project_a"`
	B        string `json:"project_b"`
	Visitors int64  `json:"visitors"`
}

// Security is observed authentication and security actions.
type Security struct {
	Auth       []AuthStats     `json:"auth_decisions"`
	Actions    []SecurityStats `json:"security_actions"`
	Associated int64           `json:"events_with_visitor"`
	Without    int64           `json:"events_without_visitor"`
	Recent     []Event         `json:"recent"`
}

// AuthStats counts Access decisions for an application.
type AuthStats struct {
	App     *string `json:"app"`
	Host    *string `json:"host"`
	Allowed int64   `json:"allowed"`
	Denied  int64   `json:"denied"`
}

// SecurityStats counts sampled security actions; the estimate scales by the sample interval.
type SecurityStats struct {
	Action   string  `json:"action"`
	Source   *string `json:"source"`
	Sampled  int64   `json:"sampled_events"`
	Estimate int64   `json:"estimated_events"`
}
