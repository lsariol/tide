package domain

import (
	"mime"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// Rules decide what a request means for statistics; built from the settings file.
type Rules struct {
	StaticPrefixes   []string
	StaticExtensions []string
	BackgroundPaths  []string // exact paths, or prefixes ending in /
	APIPrefixes      []string
	ExcludedIPs      []netip.Prefix
	ExcludedAgents   []string // User-Agent prefixes
	ExcludedPaths    []string
}

// Facts are what classification looks at, from the event's observations.
type Facts struct {
	Kind        Kind
	Method      string
	Path        string
	Status      *int
	ContentType string
	Legacy      bool // a hand-written line without a media type
	Excluded    string
}

// Class is how an event counts.
type Class struct {
	Excluded      string
	Static        bool
	Background    bool
	PageView      bool
	PageViewBasis string // content_type, legacy_path, or unclassified
	Meaningful    bool   // may start or extend a session
}

// Classify applies the page view and session rules.
func (r Rules) Classify(f Facts) Class {
	c := Class{Excluded: f.Excluded}
	switch f.Kind {
	case KindAuth:
		c.Meaningful = c.Excluded == ""
		return c
	case KindCustom:
		c.Meaningful = c.Excluded == ""
		return c
	case KindSecurity:
		return c
	}
	c.Static = r.IsStatic(f.Path)
	c.Background = r.matchAny(r.BackgroundPaths, f.Path)
	api := hasAnyPrefix(f.Path, r.APIPrefixes)
	if c.Excluded != "" {
		return c
	}
	c.Meaningful = !c.Static && !c.Background && f.Method != "OPTIONS"
	if f.Method != "GET" || c.Static || c.Background || api || f.Status == nil {
		return c
	}
	status := *f.Status
	ct := MediaType(f.ContentType)
	switch {
	case ct == "text/html" && (status >= 200 && status < 300 || status == 304):
		c.PageView, c.PageViewBasis = true, "content_type"
	case ct == "" && f.Legacy && status >= 200 && status < 300 && path.Ext(f.Path) == "":
		c.PageView, c.PageViewBasis = true, "legacy_path"
	case ct == "" && status >= 200 && status < 300:
		c.PageViewBasis = "unclassified"
	}
	return c
}

// IsStatic reports an asset path.
func (r Rules) IsStatic(p string) bool {
	if hasAnyPrefix(p, r.StaticPrefixes) {
		return true
	}
	ext := strings.ToLower(path.Ext(p))
	for _, e := range r.StaticExtensions {
		if ext == e {
			return true
		}
	}
	return false
}

// Exclusion is why a request is kept out of visitor statistics, or empty.
func (r Rules) Exclusion(ip netip.Addr, userAgent, p string, monitor bool) string {
	switch {
	case monitor:
		return "monitor"
	case ip.IsValid() && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()):
		return "internal_address"
	case r.matchAny(r.ExcludedPaths, p):
		return "path"
	case userAgent != "" && hasAnyPrefix(userAgent, r.ExcludedAgents):
		return "user_agent"
	}
	if ip.IsValid() {
		for _, pre := range r.ExcludedIPs {
			if pre.Contains(ip) {
				return "address"
			}
		}
	}
	return ""
}

func (r Rules) matchAny(list []string, p string) bool {
	for _, m := range list {
		if p == m || (strings.HasSuffix(m, "/") && strings.HasPrefix(p, m)) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// MediaType is a Content-Type's media type, lowercase without parameters, or empty.
func MediaType(ct string) string {
	ct = strings.TrimSpace(ct)
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	return strings.ToLower(mt)
}

var (
	uuidPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexPattern   = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	digitsRun    = regexp.MustCompile(`[0-9]{5,}`)
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,}$`)
)

const (
	maxPathBytes    = 512
	maxPathSegments = 32
)

// SanitizePath keeps a path without query or fragment, with private-looking segments as {id}.
// It follows blackboxlog's rules, so legacy lines and edge paths read like canonical ones.
func SanitizePath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	segs := strings.Split(p, "/")
	if len(segs) > maxPathSegments+1 {
		segs = segs[:maxPathSegments+1]
	}
	for i, s := range segs {
		if s != "" && privateSegment(s) {
			segs[i] = "{id}"
		}
	}
	out := strings.Join(segs, "/")
	for len(out) > maxPathBytes {
		out = out[:strings.LastIndex(out[:maxPathBytes], "/")]
		if out == "" {
			out = "/"
		}
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, out)
}

func privateSegment(s string) bool {
	if len(s) > 80 || strings.Contains(s, "@") || strings.Contains(s, "%40") {
		return true
	}
	if digitsRun.MatchString(s) || uuidPattern.MatchString(s) || hexPattern.MatchString(s) {
		return true
	}
	if tokenPattern.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.IndexFunc(s, unicode.IsLetter) >= 0 {
		return true
	}
	return false
}

// Referrer splits a cleaned referrer into its host and path; anything but http(s) is unknown.
func Referrer(raw string) (host, p string, ok bool) {
	if raw == "" {
		return "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", false
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	p = SanitizePath(u.EscapedPath())
	return host, p, true
}

// CleanReferrer rebuilds a referrer as scheme://host/path, never userinfo, query or fragment.
func CleanReferrer(raw string) string {
	host, p, ok := Referrer(raw)
	if !ok {
		return ""
	}
	u, _ := url.Parse(raw)
	return u.Scheme + "://" + host + p
}

// CleanHost lowercases a host name and drops its port and trailing dot.
func CleanHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h, "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// UserAgent reduces a User-Agent to coarse categories; the string itself is never kept.
func UserAgent(ua string) (class, browser, os string) {
	if ua == "" {
		return "unknown", "", ""
	}
	l := strings.ToLower(ua)
	for _, b := range []string{"bot", "crawler", "spider", "curl/", "wget/", "python-", "go-http-client", "headless", "uptime", "monitor", "httpclient", "okhttp", "java/"} {
		if strings.Contains(l, b) {
			return "bot", "", ""
		}
	}
	class = "browser"
	switch {
	case strings.Contains(l, "edg/"):
		browser = "edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		browser = "opera"
	case strings.Contains(l, "firefox/"):
		browser = "firefox"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/"):
		browser = "chrome"
	case strings.Contains(l, "safari/"):
		browser = "safari"
	default:
		class, browser = "other", ""
	}
	switch {
	case strings.Contains(l, "android"):
		os = "android"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipad") || strings.Contains(l, "ios"):
		os = "ios"
	case strings.Contains(l, "windows"):
		os = "windows"
	case strings.Contains(l, "mac os") || strings.Contains(l, "macintosh"):
		os = "macos"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		os = "linux"
	}
	return class, browser, os
}
