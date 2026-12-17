package domain

import (
	"net/netip"
	"testing"
)

func TestParseUserAgent(t *testing.T) {
	cases := []struct{ ua, class, token, browser, os string }{
		{"", ClassUnknown, "", "", ""},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", ClassBrowser, "", "chrome", "windows"},
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0", ClassBrowser, "", "edge", "windows"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1", ClassBrowser, "", "safari", "ios"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", ClassBrowser, "", "firefox", "linux"},
		{"Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36", ClassBrowser, "", "chrome", "android"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", ClassAutomated, "GPTBot", "", ""},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot", ClassAutomated, "ChatGPT-User", "", ""},
		{"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", ClassAutomated, "Googlebot", "", ""},
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 HeadlessChrome/120.0 Safari/537.36", ClassAutomated, "HeadlessChrome", "", ""},
		{"curl/8.5.0", ClassAutomated, "curl", "", ""},
		{"python-requests/2.31.0", ClassAutomated, "python-requests", "", ""},
		{"Mozilla/5.0 (compatible; ExampleBot/0.1; +https://example.com/bot)", ClassAutomated, "ExampleBot", "", ""},
		{"Mozilla/5.0 (compatible; Example-Crawler 2.0)", ClassAutomated, "Example-Crawler", "", ""},
		{"SomethingElse/1.0", ClassOther, "", "", ""},
	}
	for _, c := range cases {
		got := ParseUserAgent(c.ua)
		if got.Class != c.class || got.Token != c.token || got.Browser != c.browser || got.OS != c.os {
			t.Errorf("ParseUserAgent(%q) = %+v", c.ua, got)
		}
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct{ token, id, category string }{
		{"GPTBot", "gptbot", CatAICrawler},
		{"ChatGPT-User", "chatgpt-user", CatAIAssistant},
		{"Claude-SearchBot", "claude-searchbot", CatAISearch},
		{"ClaudeBot", "claudebot", CatAICrawler},
		{"Googlebot-Image", "googlebot-image", CatSearch},
		{"Slackbot-LinkExpanding", "slackbot", CatSocial},
		{"curl", "curl", CatHTTPClient},
		{"ExampleBot", "", CatOtherBot},
		{"", "", ""},
	}
	for _, c := range cases {
		a, cat := Identify(c.token)
		id := ""
		if a != nil {
			id = a.ID
		}
		if id != c.id || cat != c.category {
			t.Errorf("Identify(%q) = %q %q, want %q %q", c.token, id, cat, c.id, c.category)
		}
	}
}

// Every cataloged agent must be found again from the token its own name produces, or a rebuild would lose it.
func TestCatalogRoundTrip(t *testing.T) {
	seen := map[string]bool{}
	lists := map[string]bool{}
	for _, l := range RangeLists {
		lists[l.ID] = true
	}
	cats := map[string]bool{}
	for _, c := range Categories {
		cats[c.ID] = true
	}
	for _, a := range Catalog {
		if seen[a.ID] {
			t.Errorf("duplicate agent %q", a.ID)
		}
		seen[a.ID] = true
		if !cats[a.Category] {
			t.Errorf("%s: unknown category %q", a.ID, a.Category)
		}
		if a.Ranges != "" && !lists[a.Ranges] {
			t.Errorf("%s: unknown range list %q", a.ID, a.Ranges)
		}
		ua := "Mozilla/5.0 (compatible; " + a.match[0] + "/1.0)"
		c := ParseUserAgent(ua)
		got, _ := Identify(c.Token)
		if c.Class != ClassAutomated || got == nil || got.ID != a.ID {
			t.Errorf("%s: %q parsed as %+v, identified as %v", a.ID, ua, c, got)
		}
	}
}

func TestVerify(t *testing.T) {
	r := Ranges{"openai-gptbot": {netip.MustParsePrefix("192.0.2.0/24")}}
	gpt := AgentByID("gptbot")
	ok := netip.MustParseAddr("192.0.2.9")
	bad := netip.MustParseAddr("198.51.100.1")
	cases := []struct {
		a     *Agent
		ip    netip.Addr
		trust Trust
		want  string
	}{
		{gpt, ok, TrustOrigin, Verified},
		{gpt, bad, TrustEdge, Failed},
		{gpt, ok, TrustUnverified, Unverified},
		{gpt, netip.Addr{}, TrustEdge, Unverified},
		{AgentByID("chatgpt-user"), ok, TrustEdge, Unverified},
		{AgentByID("bytespider"), ok, TrustEdge, Unverified},
		{nil, ok, TrustEdge, Unverified},
	}
	for i, c := range cases {
		if got := r.Verify(c.a, c.ip, c.trust); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

func TestAIServiceOf(t *testing.T) {
	for host, want := range map[string]string{
		"chatgpt.com": "chatgpt", "www.perplexity.ai": "perplexity", "claude.ai": "claude",
		"gemini.google.com": "gemini", "google.com": "", "notchatgpt.com": "", "": "",
	} {
		if got := AIServiceOf(host); got != want {
			t.Errorf("AIServiceOf(%q) = %q, want %q", host, got, want)
		}
	}
}
