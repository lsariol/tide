package domain

import (
	"testing"
	"time"
)

func TestProbePath(t *testing.T) {
	for _, p := range []string{"/.git/HEAD", "/.env", "/.env.production", "/wp-login.php", "/wp-admin/css/", "/wp/xmlrpc.php",
		"/WP-ADMIN/", "/cgi-bin/luci", "/index.php", "/admin/config.aspx", "/.aws/credentials", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"} {
		if !ProbePath(p) {
			t.Errorf("%s isn't a probe", p)
		}
	}
	for _, p := range []string{"/", "/about", "/blog/environment", "/projects/git-tools", "/contact", "/.well-known/security.txt",
		"/static/site.css", "/wp", "/php"} {
		if ProbePath(p) {
			t.Errorf("%s is a probe", p)
		}
	}
}

func TestSessionAutomation(t *testing.T) {
	at := time.Date(2026, 12, 17, 23, 13, 0, 0, time.UTC)
	pages := func(n int, every time.Duration) []Hit {
		var hs []Hit
		for i := 0; i < n; i++ {
			hs = append(hs, Hit{Time: at.Add(time.Duration(i) * every), Path: "/blog", Status: 200, PageView: true})
		}
		return hs
	}
	cases := []struct {
		name string
		hits []Hit
		want string
	}{
		{"a person reading", pages(8, 40*time.Second), ""},
		{"a typo", []Hit{{Time: at, Path: "/abuot", Status: 404}}, ""},
		{"a probe the site refused", []Hit{{Time: at, Path: "/", Status: 200, PageView: true}, {Time: at.Add(time.Second), Path: "/.git/HEAD", Status: 404}}, AutomationProbe},
		{"a refused post to a script", []Hit{{Time: at, Path: "/wp/xmlrpc.php", Status: 405}}, AutomationProbe},
		{"a probe path the site serves", []Hit{{Time: at, Path: "/index.php", Status: 200}}, ""},
		{"a probe path that failed on the server", []Hit{{Time: at, Path: "/.env", Status: 500}}, ""},
		{"thirty pages in fourteen seconds", pages(30, 480*time.Millisecond), AutomationRapid},
		{"exactly the rapid threshold", pages(RapidPages, RapidSpan/time.Duration(RapidPages-1)), AutomationRapid},
		{"just under the rapid threshold", pages(RapidPages-1, 100*time.Millisecond), ""},
		{"many pages, at a reading pace", pages(60, 2*time.Second), ""},
	}
	for _, c := range cases {
		if got := SessionAutomation(c.hits); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
