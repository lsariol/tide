package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/source/cloudflare"
)

func digest(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// Access maps an Access decision. Cloudflare gives it no ID, so the key is a digest of its
// fields: two identical decisions in the same microsecond would count once.
func (n *Normalizer) Access(e cloudflare.AccessEvent) (domain.Observation, Verdict, string) {
	if e.CreatedAt.IsZero() {
		return domain.Observation{}, Malformed, "access_without_time"
	}
	t := e.CreatedAt.UTC()
	if !n.Cfg.Start.IsZero() && t.Before(n.Cfg.Start) {
		return domain.Observation{}, Ignored, "before_historical_start"
	}
	o := domain.Observation{
		Source:      domain.SourceAccess,
		Partition:   "account",
		ExternalKey: digest(t.Format("2006-01-02T15:04:05.000000Z"), e.RayID, e.AppUID, e.IPAddress, e.Action, fmt.Sprint(e.Allowed), e.Connection),
		Kind:        domain.KindAuth,
		Side:        domain.SideEdge,
		Time:        t,
		EventName:   "access",
		Action:      "decision",
		AuthAllowed: domain.Bool(e.Allowed),
		AuthApp:     e.AppUID,
		AuthAction:  strings.ToLower(e.Action),
	}
	host, path, _ := strings.Cut(e.AppDomain, "/")
	o.Host = domain.CleanHost(host)
	if path != "" {
		o.Path = domain.SanitizePath("/" + path)
	}
	if ip, ok := domain.ParseIP(e.IPAddress); ok {
		o.IP, o.Trust = ip, domain.TrustEdge
	}
	o.RayID = NormRay(e.RayID)
	o.Excluded = n.Rules.Exclusion(o.IP, "", "", false)
	return o, Accepted, ""
}

// Security maps one sampled security action; each rule and action of a request stays its own observation.
func (n *Normalizer) Security(zone string, e cloudflare.SecurityEvent) (domain.Observation, Verdict, string) {
	if e.Datetime.IsZero() || e.Action == "" {
		return domain.Observation{}, Malformed, "security_without_time_or_action"
	}
	t := e.Datetime.UTC()
	if !n.Cfg.Start.IsZero() && t.Before(n.Cfg.Start) {
		return domain.Observation{}, Ignored, "before_historical_start"
	}
	o := domain.Observation{
		Source:         domain.SourceSecurity,
		Partition:      zone,
		ExternalKey:    digest(e.RayName, e.RuleID, e.Action, e.Source, fmt.Sprint(e.MatchIndex), t.Format("2006-01-02T15:04:05.999999999Z")),
		Kind:           domain.KindSecurity,
		Side:           domain.SideEdge,
		Time:           t,
		EventName:      "security",
		Action:         strings.ToLower(e.Action),
		Host:           domain.CleanHost(e.Host),
		Method:         method(e.Method),
		Path:           domain.SanitizePath(e.Path),
		SecurityAction: strings.ToLower(e.Action),
		SecuritySource: strings.ToLower(e.Source),
		RuleID:         e.RuleID,
		SampleInterval: max(e.SampleInterval, 1),
		Country:        strings.ToUpper(e.Country),
	}
	if e.EdgeResponseStatus >= 100 {
		o.Status = domain.Int(e.EdgeResponseStatus)
	}
	if ip, ok := domain.ParseIP(e.ClientIP); ok {
		o.IP, o.Trust = ip, domain.TrustEdge
	}
	o.RayID = NormRay(e.RayName)
	o.UAClass, o.UABrowser, o.UAOS = domain.UserAgent(e.UserAgent)
	o.Excluded = n.Rules.Exclusion(o.IP, e.UserAgent, o.Path, false)
	return o, Accepted, ""
}

// Logpush maps one HTTP request line from the edge. It's used by fixtures and tests only:
// no receiver exists until a destination and a spending cap are approved.
func (n *Normalizer) Logpush(zone string, r cloudflare.LogpushRequest) (domain.Observation, Verdict, string) {
	ray := NormRay(r.RayID)
	if ray == "" {
		return domain.Observation{}, Malformed, "logpush_bad_ray"
	}
	o := domain.Observation{
		Source:      domain.SourceLogpush,
		Partition:   zone,
		ExternalKey: ray,
		Kind:        domain.KindHTTP,
		Side:        domain.SideEdge,
		Time:        r.EdgeStartTimestamp.UTC(),
		EventName:   "http",
		Action:      "request",
		Host:        domain.CleanHost(r.ClientRequestHost),
		Method:      method(r.ClientRequestMethod),
		Path:        domain.SanitizePath(r.ClientRequestPath),
		RayID:       ray,
		ContentType: domain.MediaType(r.EdgeResponseContentType),
		Referrer:    domain.CleanReferrer(r.ClientRequestReferer),
		CacheStatus: strings.ToLower(r.CacheCacheStatus),
		Country:     strings.ToUpper(r.ClientCountry),
	}
	if r.EdgeResponseStatus >= 100 {
		o.Status = domain.Int(r.EdgeResponseStatus)
	}
	if r.EdgeResponseBytes >= 0 {
		o.ResponseBytes = domain.Int64(r.EdgeResponseBytes)
	}
	if ip, ok := domain.ParseIP(r.ClientIP); ok {
		o.IP, o.Trust = ip, domain.TrustEdge
	}
	o.UAClass, o.UABrowser, o.UAOS = domain.UserAgent(r.ClientRequestUserAgent)
	o.Excluded = n.Rules.Exclusion(o.IP, r.ClientRequestUserAgent, o.Path, false)
	return o, Accepted, ""
}
