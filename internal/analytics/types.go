// Package analytics computes Tide's fixed statistics on demand with bounded read-only SQL.
// Its types are the API's response schema, version 2.
package analytics

import "time"

// SchemaVersion is the response schema's version. Version 2 added traffic classes, agents and
// edge estimates and removed the edge/origin merge fields; consumers check it and refuse others.
const SchemaVersion = 2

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
	Capability    string     `json:"capability" enum:"full_within_scope|observed|sampled|estimated|disabled"`
	State         string     `json:"state" enum:"ok|behind|degraded|stale|unknown|disabled"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	CaughtUpAt    *time.Time `json:"caught_up_at"`
	NewestEventAt *time.Time `json:"newest_event_at"`
	Note          string     `json:"note,omitempty"`
	Label         string     `json:"label,omitempty"` // what a person knows the partition by, such as a zone's hosts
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

// Overview is the ecosystem summary. Requests count every client; engagement counts only
// browsers, and automated traffic is summarized on its own.
type Overview struct {
	Requests       Change         `json:"requests"`
	TrafficClasses ClassCounts    `json:"traffic_classes"`
	Engagement     Engagement     `json:"engagement"`
	Automated      AutomatedBrief `json:"automated"`
	AIReferrals    []AIReferral   `json:"ai_referrals"`
	Edge           *EdgeBrief     `json:"edge"`
	Unassociated   int64          `json:"requests_without_visitor"`
	Excluded       int64          `json:"requests_excluded"`
	ServerErrors   int64          `json:"responses_5xx"`
	ClientErrors   int64          `json:"responses_4xx"`
	AuthDecisions  int64          `json:"auth_decisions"`
	SecurityEvts   int64          `json:"security_events_sampled"`
	TopProjects    []ProjectStats `json:"top_projects"`
	TopReferrers   []NamedCount   `json:"top_referrers"`
	Trend          []Bucket       `json:"trend"`
}

// ClassCounts splits requests by what their client declared: browser-like, automated (a bot,
// crawler, AI agent, tool or headless browser), other software, or no User-Agent at all.
type ClassCounts struct {
	Browser   int64 `json:"browser"`
	Automated int64 `json:"automated"`
	Other     int64 `json:"other"`
	Unknown   int64 `json:"unknown"`
}

// Engagement is browsers' traffic: a mainstream browser's User-Agent with no declared automation
// and no automated behaviour. That isn't proof of a person. Visitors and sessions count only with a
// page view, so a failed request, an API call or a probe alone is never engagement.
type Engagement struct {
	PageViews       Change       `json:"page_views"`
	Visitors        VisitorCount `json:"visitors"`
	Sessions        Change       `json:"sessions_started"`
	PagesPerSession *float64     `json:"page_views_per_session"`
	BounceRate      *float64     `json:"single_page_session_ratio"`
	MedianDurationS *float64     `json:"median_session_duration_s"`
	// UnclassifiedPageViews are page views from other and unknown clients, counted apart.
	UnclassifiedPageViews int64 `json:"unclassified_page_views"`
}

// AutomatedBrief summarizes automated traffic: declared, or a browser's whose session behaved like a
// program. Verified, failed, unverified and unidentified add up to requests.
type AutomatedBrief struct {
	Requests     Change       `json:"requests"`
	Share        *float64     `json:"share_of_requests"`
	AIRequests   int64        `json:"ai_requests"`
	Agents       int64        `json:"agents"`
	Verified     int64        `json:"verified_requests"`
	Failed       int64        `json:"failed_verification_requests"`
	Unverified   int64        `json:"unverified_requests"`
	Unidentified int64        `json:"unidentified_requests"`
	TopAgents    []AgentCount `json:"top_agents"`
	Categories   []NamedCount `json:"categories"`
}

// AgentCount is a named agent and its requests.
type AgentCount struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Operator *string `json:"operator"`
	Category string  `json:"category"`
	Requests int64   `json:"requests"`
}

// AIReferral is sessions that arrived from an AI product's link.
type AIReferral struct {
	Service  string `json:"service"`
	Name     string `json:"name"`
	Operator string `json:"operator"`
	Sessions int64  `json:"sessions"`
}

// Bucket is one time bucket. Request values are null before the filter's first request line, and
// class-dependent ones (automated requests, page views, visitors, sessions) before its first line
// that recorded the client: unknown, not zero. Page views, visitors and sessions are browsers';
// requests count every client.
type Bucket struct {
	Start     time.Time `json:"start"`
	Requests  *int64    `json:"requests"`
	Automated *int64    `json:"automated_requests"`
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

// Traffic is requests over time and their breakdowns, as the origin observed them, and
// Cloudflare's separate estimate of what reached its edge.
type Traffic struct {
	Buckets  []Bucket     `json:"buckets"`
	Methods  []NamedCount `json:"methods"`
	Statuses []NamedCount `json:"status_classes"`
	Classes  ClassCounts  `json:"traffic_classes"`
	Basis    BasisCounts  `json:"classification_basis"`
	// Exclusions are the requests left out of these numbers, by reason.
	Exclusions []NamedCount `json:"exclusions"`
	Latency    Latency      `json:"origin_latency_ms"`
	Bytes      Bytes        `json:"response_bytes"`
	Audience   Audience     `json:"audience"`
	Routes     []RouteStats `json:"top_routes"`
	// FailingRoutes are the paths that answered the most 5xx, then 4xx, static and background
	// requests included: the paths behind status_classes' errors.
	FailingRoutes []RouteStats `json:"top_failing_routes"`
	Edge          *Edge        `json:"edge"`
}

// BasisCounts says how requests were classified: from their User-Agent, by the coarser rules
// before the User-Agent was read (and it's no longer available), not at all because the line
// never recorded the client (not_logged), or not at all because the client sent none.
type BasisCounts struct {
	UserAgent  int64 `json:"user_agent"`
	Historical int64 `json:"historical"`
	NotLogged  int64 `json:"not_logged"`
	None       int64 `json:"none"`
}

// Latency is origin time percentiles, null without samples.
type Latency struct {
	Samples int64    `json:"samples"`
	P50     *float64 `json:"p50"`
	P95     *float64 `json:"p95"`
	P99     *float64 `json:"p99"`
}

// Bytes are response body bytes the origin reported.
type Bytes struct {
	Origin        *int64 `json:"origin_observed"`
	OriginSamples int64  `json:"origin_samples"`
}

// Audience is browser-like traffic's coarse client categories; nothing finer is kept.
type Audience struct {
	Browsers  []NamedCount `json:"browsers"`
	Systems   []NamedCount `json:"operating_systems"`
	Countries []NamedCount `json:"countries"`
}

// RouteStats is one path, as requested (sanitized), with the route template the service matched
// most often for it; hand-written lines and the edge have no route.
type RouteStats struct {
	Project   *string `json:"project"`
	Host      *string `json:"host"`
	Path      string  `json:"path"`
	Route     *string `json:"route"`
	Requests  int64   `json:"requests"`
	PageViews int64   `json:"page_views"`
	// Responses4xx and Responses5xx count the requests whose client got a 4xx or a 5xx status.
	Responses4xx int64 `json:"responses_4xx"`
	Responses5xx int64 `json:"responses_5xx"`
}

// Project is a stable project with its names, hosts and services.
type Project struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Origin          string          `json:"origin"`
	Aliases         []string        `json:"aliases"`
	Hosts           []string        `json:"hosts"`
	Services        []string        `json:"services"`
	Created         time.Time       `json:"created_at"`
	Instrumentation Instrumentation `json:"instrumentation"`
}

// Instrumentation says what a project logs that Tide can count, so zero is told from unknown.
// canonical: request records that carry the client (traffic classes and engagement from
// classified_from); legacy: only hand-written request lines (requests, never classes or visitors);
// none: no request line at all, so every origin figure is unknown.
type Instrumentation struct {
	State          string     `json:"state" enum:"canonical|legacy|none"`
	RequestsFrom   *time.Time `json:"requests_from"`
	ClassifiedFrom *time.Time `json:"classified_from"`
}

// ProjectStats is a project's counts in the range; page views, visitors and sessions are browser-like.
type ProjectStats struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Requests  int64  `json:"requests"`
	Automated int64  `json:"automated_requests"`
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
	Classes   []string  `json:"traffic_classes"`
	Agents    []string  `json:"agents"`
	Client    Client    `json:"client"`
}

// Client is a visitor's last coarse client, when observed.
type Client struct {
	Class   *string `json:"traffic_class"`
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
	AIService    *string   `json:"referrer_ai_service"`
	Projects     []string  `json:"projects"`
	Class        string    `json:"traffic_class" enum:"browser|automated|other|unknown"`
	Agent        *string   `json:"agent"`
	Automation   *string   `json:"automation" enum:"probe|rapid"` // why a browser's session counts as automated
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
	ID            string      `json:"id"`
	Time          time.Time   `json:"time"`
	Kind          string      `json:"kind"`
	Event         *string     `json:"event"`
	Action        *string     `json:"action"`
	Project       *string     `json:"project"`
	Service       *string     `json:"service"`
	Host          *string     `json:"host"`
	Method        *string     `json:"method"`
	Path          *string     `json:"path"`
	Route         *string     `json:"route"`
	Status        *int        `json:"status"`
	DurationMS    *int64      `json:"origin_duration_ms"`
	ContentType   *string     `json:"content_type"`
	PageView      bool        `json:"page_view"`
	PageViewBasis *string     `json:"page_view_basis"`
	Meaningful    bool        `json:"meaningful"`
	Background    bool        `json:"background"`
	Static        bool        `json:"static"`
	Excluded      *string     `json:"excluded"`
	Referrer      *string     `json:"referrer"`
	AIService     *string     `json:"referrer_ai_service"`
	Evidence      *string     `json:"referrer_evidence"`
	Sampled       bool        `json:"sampled"`
	SampleRate    *int        `json:"sample_interval"`
	SecAction     *string     `json:"security_action"`
	AuthAllowed   *bool       `json:"auth_allowed"`
	Client        EventClient `json:"client"`
	Trust         string      `json:"ip_trust"`
	VisitorID     *string     `json:"visitor_id"`
	VisitorLabel  *string     `json:"visitor_label"`
	SessionID     *string     `json:"session_id"`
	RelatedID     *string     `json:"related_event_id"`
	Attrs         any         `json:"attributes"`
	Sources       []string    `json:"sources"`
	Refs          []Ref       `json:"refs"`
}

// EventClient is what an event's User-Agent said, reduced to categories, and whether a named agent's
// address matched its operator's published list.
type EventClient struct {
	Class        string  `json:"traffic_class" enum:"browser|automated|other|unknown"`
	Basis        string  `json:"basis" enum:"user_agent|historical|not_logged|none"`
	Automation   *string `json:"automation" enum:"probe|rapid"` // why a browser's request counts as automated
	Browser      *string `json:"browser"`
	OS           *string `json:"os"`
	Agent        *string `json:"agent"`
	Category     *string `json:"agent_category"`
	Token        *string `json:"agent_token"`
	Verification *string `json:"verification" enum:"verified|failed|unverified"`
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

// Referrals are where browsers' sessions with a page view came from, all counted in sessions:
// external, internal and direct_or_unknown add up to those sessions (beyond the lists' 50 entries).
type Referrals struct {
	AI            []AIReferral   `json:"ai_referrals"`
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
