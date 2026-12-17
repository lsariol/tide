// Package ingest turns source records into observations and folds them into
// events, visitors and sessions, and runs the source workers.
package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/blackbox"
)

// Verdict is what happened to one source record.
type Verdict int

const (
	Accepted  Verdict = iota // became an observation
	Ignored                  // not relevant to analytics; it stays in Blackbox
	Malformed                // looked relevant but couldn't be used
)

// Normalizer maps records to observations under the settings file's rules.
type Normalizer struct {
	Cfg   *config.File
	Rules domain.Rules
}

// NewNormalizer builds the rules from the settings.
func NewNormalizer(cfg *config.File) *Normalizer {
	return &Normalizer{Cfg: cfg, Rules: RulesFrom(cfg)}
}

// RulesFrom builds the classification rules.
func RulesFrom(cfg *config.File) domain.Rules {
	return domain.Rules{
		StaticPrefixes:   cfg.Classification.StaticPrefixes,
		StaticExtensions: cfg.Classification.StaticExtensions,
		BackgroundPaths:  cfg.Classification.BackgroundPaths,
		APIPrefixes:      cfg.Classification.APIPrefixes,
		ExcludedIPs:      cfg.ExcludedIPs,
		ExcludedAgents:   cfg.Exclusions.UserAgents,
		ExcludedPaths:    cfg.Exclusions.Paths,
		ExcludedHosts:    cfg.Exclusions.Hosts,
	}
}

var (
	namePattern    = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	safeIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_\-.:]{1,128}$`)
	methodPattern  = regexp.MustCompile(`^[A-Z_\-]{1,16}$`)
	routeMax       = 256
	attrValueMax   = 128
	maxCustomAttrs = 32
)

// outcomes are the values a canonical request may carry; anything else is kept as "unknown".
var outcomes = map[string]bool{"ok": true, "refused": true, "error": true, "timeout": true, "canceled": true, "aborted": true}

// reserved fields are never kept as custom attributes.
var reserved = map[string]bool{
	"time": true, "level": true, "msg": true, "schema_version": true, "event": true, "action": true, "event_id": true,
	"request_id": true, "source": true, "visitor_id": true, "session_id": true, "project": true, "service": true,
	"container": true, "version": true, "client_ip": true, "ip": true, "attrs_dropped": true,
}

// Blackbox maps one feed record. reason names why a record was ignored or malformed.
func (n *Normalizer) Blackbox(rec blackbox.Record, epoch string) (domain.Observation, Verdict, string) {
	project := ""
	if rec.Project != nil {
		project = *rec.Project
	}
	if n.Cfg.Ignored(project) {
		return domain.Observation{}, Ignored, "ignored_project"
	}
	if !n.Cfg.Start.IsZero() && rec.TS.Before(n.Cfg.Start) {
		return domain.Observation{}, Ignored, "before_historical_start"
	}
	var attrs map[string]any
	if len(rec.Attrs) > 0 && !bytes.Equal(rec.Attrs, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(rec.Attrs))
		dec.UseNumber()
		if err := dec.Decode(&attrs); err != nil {
			return domain.Observation{}, Malformed, "attrs_not_an_object"
		}
	}
	o := domain.Observation{
		Source:        domain.SourceBlackbox,
		Partition:     "feed",
		ExternalKey:   fmt.Sprintf("%s:%d", epoch, rec.ID),
		Time:          rec.TS.UTC(),
		ProjectAlias:  project,
		Service:       rec.Service,
		Container:     rec.Container,
		Level:         rec.Level,
		BlackboxID:    domain.Int64(rec.ID),
		BlackboxEpoch: epoch,
		ContentFP:     contentFingerprint(rec),
		Truncated:     rec.Truncated,
		AttrsDropped:  rec.AttrsDropped,
		Side:          domain.SideOrigin,
	}
	if rec.Version != nil {
		o.Version = *rec.Version
	}

	if sv, has := attrs["schema_version"]; has {
		if num, ok := sv.(json.Number); !ok || num.String() != "1" {
			return o, Malformed, "unsupported_schema_version"
		}
		event, _ := attrs["event"].(string)
		action, _ := attrs["action"].(string)
		if !namePattern.MatchString(event) || !namePattern.MatchString(action) {
			return o, Malformed, "invalid_event_name"
		}
		o.EventName, o.Action = event, action
		o.RequestID = safeID(attrs["request_id"])
		o.ExtEventID = safeID(attrs["event_id"])
		if event == "http" && action == "request" {
			return n.canonicalHTTP(o, attrs)
		}
		o.Kind, o.Side = domain.KindCustom, domain.SideNone
		o.Attrs = n.customAttrs(attrs)
		return o, Accepted, ""
	}
	if rec.AttrsDropped && attrs == nil {
		return o, Ignored, "attrs_dropped"
	}
	if rec.Truncated && attrs == nil && strings.Contains(rec.Message, `"schema_version"`) {
		return o, Malformed, "truncated_event"
	}
	if comp, _ := attrs["component"].(string); comp == "http" && rec.Message == "request" {
		legacy, ok := n.Cfg.LegacyFor(project)
		if !ok {
			return o, Ignored, "legacy_not_allowed"
		}
		return n.legacyHTTP(o, attrs, legacy)
	}
	return o, Ignored, "not_an_event"
}

// canonicalHTTP reads blackboxlog's event=http action=request fields.
func (n *Normalizer) canonicalHTTP(o domain.Observation, a map[string]any) (domain.Observation, Verdict, string) {
	o.Kind = domain.KindHTTP
	o.Method = method(a["method"])
	if o.Method == "" {
		return o, Malformed, "http_without_method"
	}
	if p, ok := a["path"].(string); ok {
		o.Path = domain.SanitizePath(p)
	}
	if r, ok := a["route"].(string); ok && len(r) <= routeMax {
		o.Route = r
	}
	if h, ok := a["host"].(string); ok {
		o.Host = domain.CleanHost(h)
	}
	o.Status = statusOf(a["status"])
	o.DurationMS = nonNegative(a["duration_ms"])
	if s, _ := a["outcome"].(string); s != "" {
		if outcomes[s] {
			o.Outcome = s
		} else {
			o.Outcome = "unknown"
		}
	}
	if ct, ok := a["content_type"].(string); ok {
		o.ContentType = domain.MediaType(ct)
	}
	o.ResponseBytes = nonNegative(a["response_bytes"])
	o.RequestBytes = nonNegative(a["request_bytes"])
	if r, ok := a["referrer"].(string); ok {
		o.Referrer = domain.CleanReferrer(r)
	}
	if r, ok := a["redirect_location"].(string); ok {
		if strings.HasPrefix(r, "/") {
			o.RedirectLocation = domain.SanitizePath(r)
		} else {
			o.RedirectLocation = domain.CleanReferrer(r)
		}
	}
	ua, _ := a["user_agent"].(string)
	o.SetClient(ua)
	if s, ok := a["client_ip"].(string); ok {
		if ip, ok := domain.ParseIP(s); ok {
			o.IP, o.Trust = ip, domain.TrustOrigin
		}
	}
	// blackboxlog writes ray_id only with a verified client_ip; without one it isn't trusted.
	if r, ok := a["ray_id"].(string); ok && o.IP.IsValid() {
		o.RayID = NormRay(r)
	}
	monitor, _ := a["monitor"].(bool)
	o.Excluded = n.Rules.Exclusion(o.IP, ua, o.Path, monitor)
	if o.Excluded == "" && n.Rules.HostExcluded(o.Host) {
		o.Excluded = "host"
	}
	return o, Accepted, ""
}

// legacyHTTP reads a hand-written request line (method, path, status, duration_ms, ip).
func (n *Normalizer) legacyHTTP(o domain.Observation, a map[string]any, l config.Legacy) (domain.Observation, Verdict, string) {
	o.Kind, o.Legacy = domain.KindHTTP, true
	o.EventName, o.Action = "http", "request"
	o.Method = method(a["method"])
	p, _ := a["path"].(string)
	o.Status = statusOf(a["status"])
	if o.Method == "" || p == "" || o.Status == nil {
		return o, Malformed, "legacy_missing_fields"
	}
	o.Path = domain.SanitizePath(p)
	o.Host = l.Host
	o.DurationMS = nonNegative(a["duration_ms"])
	switch {
	case *o.Status >= 500:
		o.Outcome = "error"
	case *o.Status >= 400:
		o.Outcome = "refused"
	default:
		o.Outcome = "ok"
	}
	o.SetClient("")
	if s, ok := a["ip"].(string); ok {
		if ip, ok := domain.ParseIP(s); ok {
			o.IP, o.Trust = ip, domain.TrustUnverified
			if l.IPTrust == "trusted" {
				o.Trust = domain.TrustOrigin
			}
		}
	}
	o.Excluded = n.Rules.Exclusion(o.IP, "", o.Path, false)
	if o.Excluded == "" && n.Rules.HostExcluded(o.Host) {
		o.Excluded = "host"
	}
	return o, Accepted, ""
}

// customAttrs keeps allowlisted plain values: short strings, numbers and booleans.
func (n *Normalizer) customAttrs(a map[string]any) map[string]any {
	out := map[string]any{}
	for _, name := range n.Cfg.Events.Attributes {
		if reserved[name] || len(out) >= maxCustomAttrs {
			continue
		}
		switch v := a[name].(type) {
		case string:
			if len(v) <= attrValueMax {
				out[name] = v
			}
		case json.Number:
			if f, err := v.Float64(); err == nil {
				out[name] = f
			}
		case bool:
			out[name] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func method(v any) string {
	s, _ := v.(string)
	s = strings.ToUpper(s)
	if s == "" {
		return ""
	}
	if !methodPattern.MatchString(s) {
		return "OTHER"
	}
	return s
}

// statusOf reads a status as a JSON number, or as text from slog's text format.
func statusOf(v any) *int {
	var n int64
	var err error
	switch v := v.(type) {
	case json.Number:
		n, err = v.Int64()
	case string:
		n, err = strconv.ParseInt(v, 10, 32)
	default:
		return nil
	}
	if err != nil || n < 100 || n > 599 {
		return nil
	}
	return domain.Int(int(n))
}

func nonNegative(v any) *int64 {
	var n int64
	var err error
	switch v := v.(type) {
	case json.Number:
		n, err = v.Int64()
		if err != nil {
			f, ferr := v.Float64()
			if ferr != nil {
				return nil
			}
			n, err = int64(f), nil
		}
	case string:
		n, err = strconv.ParseInt(v, 10, 64)
	default:
		return nil
	}
	if err != nil || n < 0 {
		return nil
	}
	return domain.Int64(n)
}

var rayHex = regexp.MustCompile(`^[0-9a-f]{16}$`)

// NormRay is a Ray ID as 16 lowercase hex digits, without the data center suffix some sources add.
func NormRay(s string) string {
	s, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(s)), "-")
	if rayHex.MatchString(s) {
		return s
	}
	return ""
}

func safeID(v any) string {
	s, _ := v.(string)
	if safeIDPattern.MatchString(s) {
		return s
	}
	return ""
}

// contentFingerprint identifies a line across Blackbox epochs: a restored database hands ids out again.
func contentFingerprint(r blackbox.Record) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00", r.TS.UnixNano(), r.Container, r.Stream, r.Message)
	h.Write(r.Attrs)
	return hex.EncodeToString(h.Sum(nil)[:16])
}
