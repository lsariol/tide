package domain

import (
	"net/netip"
	"testing"
)

var testRules = Rules{
	StaticPrefixes:   []string{"/static/", "/assets/"},
	StaticExtensions: []string{".css", ".js", ".png", ".ico", ".woff2"},
	BackgroundPaths:  []string{"/api/heartbeat", "/live/"},
	APIPrefixes:      []string{"/api/"},
	ExcludedIPs:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	ExcludedAgents:   []string{"Sonar/"},
	ExcludedPaths:    []string{"/healthz", "/readyz"},
}

func TestClassify(t *testing.T) {
	ok, created, moved, notMod, missing := Int(200), Int(201), Int(301), Int(304), Int(404)
	cases := []struct {
		name string
		f    Facts
		want Class
	}{
		{"html page", Facts{Kind: KindHTTP, Method: "GET", Path: "/", Status: ok, ContentType: "text/html; charset=utf-8"},
			Class{PageView: true, PageViewBasis: "content_type", Meaningful: true}},
		{"not modified", Facts{Kind: KindHTTP, Method: "GET", Path: "/", Status: notMod, ContentType: "TEXT/HTML"},
			Class{PageView: true, PageViewBasis: "content_type", Meaningful: true}},
		{"redirect", Facts{Kind: KindHTTP, Method: "GET", Path: "/old", Status: moved, ContentType: "text/html"},
			Class{Meaningful: true}},
		{"not found", Facts{Kind: KindHTTP, Method: "GET", Path: "/nope", Status: missing, ContentType: "text/html"},
			Class{Meaningful: true}},
		{"post", Facts{Kind: KindHTTP, Method: "POST", Path: "/contact", Status: created, ContentType: "text/html"},
			Class{Meaningful: true}},
		{"options", Facts{Kind: KindHTTP, Method: "OPTIONS", Path: "/", Status: ok}, Class{}},
		{"static file", Facts{Kind: KindHTTP, Method: "GET", Path: "/static/site.css", Status: ok, ContentType: "text/css"},
			Class{Static: true}},
		{"static extension", Facts{Kind: KindHTTP, Method: "GET", Path: "/favicon.ICO", Status: ok},
			Class{Static: true}},
		{"heartbeat", Facts{Kind: KindHTTP, Method: "GET", Path: "/api/heartbeat", Status: ok, ContentType: "application/json"},
			Class{Background: true}},
		{"api", Facts{Kind: KindHTTP, Method: "GET", Path: "/api/items", Status: ok, ContentType: "text/html"},
			Class{Meaningful: true}},
		{"legacy page", Facts{Kind: KindHTTP, Method: "GET", Path: "/about", Status: ok, Legacy: true},
			Class{PageView: true, PageViewBasis: "legacy_path", Meaningful: true}},
		{"legacy with extension", Facts{Kind: KindHTTP, Method: "GET", Path: "/feed.xml", Status: ok, Legacy: true},
			Class{PageViewBasis: "unclassified", Meaningful: true}},
		{"no media type", Facts{Kind: KindHTTP, Method: "GET", Path: "/about", Status: ok},
			Class{PageViewBasis: "unclassified", Meaningful: true}},
		{"cache-only edge, no status", Facts{Kind: KindHTTP, Method: "GET", Path: "/"},
			Class{Meaningful: true}},
		{"excluded", Facts{Kind: KindHTTP, Method: "GET", Path: "/", Status: ok, ContentType: "text/html", Excluded: "monitor"},
			Class{Excluded: "monitor"}},
		{"auth", Facts{Kind: KindAuth}, Class{Meaningful: true}},
		{"custom", Facts{Kind: KindCustom}, Class{Meaningful: true}},
		{"security is context", Facts{Kind: KindSecurity, Path: "/"}, Class{}},
	}
	for _, c := range cases {
		if got := testRules.Classify(c.f); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestExclusion(t *testing.T) {
	pub := netip.MustParseAddr("203.0.113.7")
	cases := []struct {
		ip      string
		ua, p   string
		monitor bool
		want    string
	}{
		{"203.0.113.7", "Mozilla/5.0", "/", false, ""},
		{"203.0.113.7", "Mozilla/5.0", "/", true, "monitor"},
		{"10.0.0.4", "Mozilla/5.0", "/", false, "internal_address"},
		{"127.0.0.1", "", "/", false, "internal_address"},
		{"fd00::1", "", "/", false, "internal_address"},
		{"203.0.113.7", "", "/healthz", false, "path"},
		{"203.0.113.7", "Sonar/1.4 (+https://status.example.com)", "/", false, "user_agent"},
		{"198.51.100.20", "Mozilla/5.0", "/", false, "address"},
	}
	for _, c := range cases {
		ip := netip.MustParseAddr(c.ip)
		if got := testRules.Exclusion(ip, c.ua, c.p, c.monitor); got != c.want {
			t.Errorf("%s %q %q: got %q, want %q", c.ip, c.ua, c.p, got, c.want)
		}
	}
	if testRules.Exclusion(netip.Addr{}, "", "/", false) != "" || testRules.Exclusion(pub, "", "/x", false) != "" {
		t.Fatal("no address")
	}
}

func TestSanitizePath(t *testing.T) {
	cases := map[string]string{
		"/":                      "/",
		"":                       "",
		"about":                  "/about",
		"/search?q=secret#top":   "/search",
		"/u/alice@example.com/x": "/u/{id}/x",
		"/u/alice%40example.com": "/u/{id}",
		"/orders/1234567":        "/orders/{id}",
		"/v/9f86d081884c7d65":    "/v/{id}",
		"/s/3fa85f64-5717-4562-b3fc-2c963f66afa6":   "/s/{id}",
		"/t/abcDEF123456ghiJKL":                     "/t/{id}",
		"/blog/2026/hello-world":                    "/blog/2026/hello-world",
		"/projects/mobile-application-architecture": "/projects/mobile-application-architecture",
		"/a\x00b": "/ab",
	}
	for in, want := range cases {
		if got := SanitizePath(in); got != want {
			t.Errorf("SanitizePath(%q) = %q, want %q", in, got, want)
		}
	}
	long := ""
	for i := 0; i < 100; i++ {
		long += "/segment"
	}
	if got := SanitizePath(long); len(got) > 512 || len(splitSegs(got)) > 33 {
		t.Fatalf("long path kept %d bytes", len(got))
	}
}

func splitSegs(p string) []string {
	var out []string
	cur := ""
	for _, r := range p {
		if r == '/' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

func TestReferrer(t *testing.T) {
	h, p, ok := Referrer("https://user:pw@Personal.Example.com./about?ref=x#frag")
	if !ok || h != "personal.example.com" || p != "/about" {
		t.Fatalf("Referrer: %q %q %v", h, p, ok)
	}
	if got := CleanReferrer("https://user:pw@personal.example.com/about?ref=x"); got != "https://personal.example.com/about" {
		t.Fatalf("CleanReferrer: %q", got)
	}
	for _, bad := range []string{"", "android-app://com.example", "javascript:alert(1)", "/relative", "https://"} {
		if _, _, ok := Referrer(bad); ok {
			t.Errorf("Referrer(%q) accepted", bad)
		}
	}
	if CleanHost("WWW.Example.com:443") != "www.example.com" || CleanHost("[2001:db8::1]") != "[2001:db8::1]" {
		t.Fatal("CleanHost")
	}
}

func TestUserAgent(t *testing.T) {
	cases := []struct{ ua, class, browser, os string }{
		{"", "unknown", "", ""},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", "browser", "chrome", "windows"},
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0", "browser", "edge", "windows"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1", "browser", "safari", "ios"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "browser", "firefox", "linux"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "bot", "", ""},
		{"curl/8.5.0", "bot", "", ""},
		{"SomethingElse/1.0", "other", "", ""},
	}
	for _, c := range cases {
		class, b, os := UserAgent(c.ua)
		if class != c.class || b != c.browser || os != c.os {
			t.Errorf("UserAgent(%q) = %s %s %s", c.ua, class, b, os)
		}
	}
}
