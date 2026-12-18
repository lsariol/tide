package domain

import (
	"path"
	"strings"
	"time"
)

// Reasons a session with a browser User-Agent is counted as automated anyway. Each names one
// observable behaviour, so a consumer can say why; a session that shows none stays a browser's.
const (
	// AutomationProbe: it asked for a path only vulnerability scanners ask for, and the site didn't have it.
	AutomationProbe = "probe"
	// AutomationRapid: it fetched pages faster than a person can follow links.
	AutomationRapid = "rapid"
)

// RapidPages page views within RapidSpan make a session rapid: a sustained page a second, which
// following links can't reach. Opening a few links in tabs at once stays well below it.
const (
	RapidPages = 20
	RapidSpan  = 20 * time.Second
)

// probeSegments are path segments that belong to software Spark's sites don't run, or to files no
// site serves: what scanners try on every address they find.
var probeSegments = map[string]bool{
	".env": true, ".git": true, ".svn": true, ".hg": true, ".aws": true, ".ssh": true, ".docker": true,
	".htaccess": true, ".htpasswd": true, ".ds_store": true, ".vscode": true, ".idea": true, ".npmrc": true,
	"wp-admin": true, "wp-includes": true, "wp-content": true, "wp-json": true, "wp-login.php": true,
	"wp-config.php": true, "xmlrpc.php": true, "phpmyadmin": true, "pma": true, "myadmin": true, "adminer": true,
	"cgi-bin": true, "server-status": true, "actuator": true, "boaform": true, "hnap1": true, "autodiscover": true,
	"owa": true, "phpunit": true,
}

// probeExtensions are server-side scripts; Spark's sites are Go programs and serve none.
var probeExtensions = map[string]bool{".php": true, ".asp": true, ".aspx": true, ".jsp": true, ".cgi": true}

// ProbePath reports a path that only vulnerability scanners ask for.
func ProbePath(p string) bool {
	p = strings.ToLower(p)
	for _, seg := range strings.Split(p, "/") {
		if probeSegments[seg] || strings.HasPrefix(seg, ".env.") {
			return true
		}
	}
	return probeExtensions[path.Ext(p)]
}

// Hit is one request of a browser's session, as the automation rules see it.
type Hit struct {
	Time     time.Time
	Path     string
	Status   int // 0 when unknown
	PageView bool
}

// SessionAutomation is why a browser's session is automated, or empty. hits are in time order.
func SessionAutomation(hits []Hit) string {
	for _, h := range hits {
		// Only a refused request counts: a path the site really serves is the site's own.
		if h.Status >= 400 && h.Status < 500 && ProbePath(h.Path) {
			return AutomationProbe
		}
	}
	var pages []time.Time
	for _, h := range hits {
		if h.PageView {
			pages = append(pages, h.Time)
		}
	}
	for i := 0; i+RapidPages-1 < len(pages); i++ {
		if pages[i+RapidPages-1].Sub(pages[i]) <= RapidSpan {
			return AutomationRapid
		}
	}
	return ""
}
