package domain

import (
	"net/netip"
	"time"
)

// Kind is what an observation is evidence of.
type Kind string

const (
	KindHTTP     Kind = "http"     // a request a service or Cloudflare served
	KindAuth     Kind = "auth"     // a Cloudflare Access decision
	KindSecurity Kind = "security" // a Cloudflare security action; sampled
	KindCustom   Kind = "custom"   // an application's own canonical event
)

// Side is where a request was observed.
type Side string

const (
	SideOrigin Side = "origin"
	SideEdge   Side = "edge"
	SideNone   Side = "none"
)

// Sources are the stable names of where observations come from.
const (
	SourceBlackbox = "blackbox"
	SourceAccess   = "cloudflare_access"
	SourceSecurity = "cloudflare_security"
	SourceLogpush  = "cloudflare_logpush"
)

// Observation is one normalized fact from one source: safe typed fields only, never a raw payload.
type Observation struct {
	ID          int64 // set once stored
	Source      string
	Partition   string
	ExternalKey string // unique within source and partition: replays deduplicate on it
	Kind        Kind
	Side        Side
	Time        time.Time // the original event time, UTC

	EventName string
	Action    string

	ProjectAlias string // the compose project Blackbox reported
	ProjectID    string // resolved during processing
	Service      string
	Container    string
	Version      string

	Host             string
	Method           string
	Path             string
	Route            string
	Status           *int
	DurationMS       *int64
	Outcome          string
	ContentType      string
	ResponseBytes    *int64
	RequestBytes     *int64
	Referrer         string // origin plus cleaned path, never query or userinfo
	RedirectLocation string
	RayID            string
	UAClass          string
	UABrowser        string
	UAOS             string
	Country          string

	IP    netip.Addr
	Trust Trust

	RequestID  string
	ExtEventID string

	CacheStatus    string
	SecurityAction string
	SecuritySource string
	RuleID         string
	SampleInterval int

	AuthAllowed *bool
	AuthApp     string
	AuthAction  string

	Attrs map[string]any // bounded allowlisted custom attributes

	Level         string
	BlackboxID    *int64
	BlackboxEpoch string
	ContentFP     string // stable across Blackbox epochs, for replays after a restore
	Truncated     bool
	AttrsDropped  bool
	Legacy        bool
	Excluded      string // why it's kept out of visitor statistics, or empty
}

// Int returns a pointer, for optional fields.
func Int(v int) *int { return &v }

// Int64 returns a pointer, for optional fields.
func Int64(v int64) *int64 { return &v }

// Bool returns a pointer, for optional fields.
func Bool(v bool) *bool { return &v }
