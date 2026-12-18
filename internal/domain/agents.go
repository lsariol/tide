package domain

import (
	"net/netip"
	"strings"
)

// Traffic classes: what kind of client sent a request. Browser-like is not the same as human.
const (
	ClassBrowser   = "browser"   // a mainstream browser's User-Agent with no automation marker
	ClassAutomated = "automated" // a declared bot, crawler, AI agent, scanner, library or headless browser
	ClassOther     = "other"     // a non-browser client that declares no automation, such as an app
	ClassUnknown   = "unknown"   // no User-Agent was observed
)

// Agent categories.
const (
	CatAICrawler   = "ai_crawler"       // collects content to train models
	CatAISearch    = "ai_search"        // indexes content for AI search answers
	CatAIAssistant = "ai_assistant"     // fetches a page because a person asked an AI assistant
	CatSearch      = "search_engine"    // a search engine's crawler
	CatSEO         = "seo"              // SEO and marketing crawlers
	CatSocial      = "social_preview"   // link previews in chat and social apps
	CatMonitoring  = "monitoring"       // uptime and performance monitors
	CatArchiver    = "archiver"         // web archives
	CatScanner     = "security_scanner" // internet-wide scanners
	CatFeedReader  = "feed_reader"      // RSS and Atom readers
	CatHTTPClient  = "http_client"      // command-line tools and programming libraries
	CatHeadless    = "headless_browser" // a browser driven by a program
	CatOtherBot    = "other_bot"        // declares itself a bot but isn't in the catalog
	// CatUndeclared is a browser User-Agent whose session behaves like a program (AutomationProbe, AutomationRapid).
	CatUndeclared = "undeclared_automation"
)

// Categories lists every category with what it means, for the catalog endpoint.
var Categories = []struct{ ID, Description string }{
	{CatAICrawler, "Collects content to train AI models"},
	{CatAISearch, "Indexes content for AI search answers"},
	{CatAIAssistant, "Fetches a page because a person asked an AI assistant"},
	{CatSearch, "A search engine's crawler"},
	{CatSEO, "SEO and marketing crawlers"},
	{CatSocial, "Builds link previews for chat and social apps"},
	{CatMonitoring, "Uptime and performance monitors"},
	{CatArchiver, "Web archives"},
	{CatScanner, "Internet-wide security scanners"},
	{CatFeedReader, "RSS and Atom feed readers"},
	{CatHTTPClient, "Command-line tools and programming libraries"},
	{CatHeadless, "A browser driven by a program"},
	{CatOtherBot, "Declares itself a bot, crawler or spider but isn't in the catalog"},
	{CatUndeclared, "Sends a browser's User-Agent, but its session probed for files no site has, or fetched pages faster than a person can"},
}

// IsAI reports a category of AI agents.
func IsAI(category string) bool {
	return category == CatAICrawler || category == CatAISearch || category == CatAIAssistant
}

// AICategories are the AI categories, for SQL filters.
var AICategories = []string{CatAICrawler, CatAISearch, CatAIAssistant}

// Agent is a known automated client, identified by what its User-Agent declares.
type Agent struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Operator string `json:"operator"`
	Category string `json:"category"`
	Purpose  string `json:"purpose"`
	// Ranges is the published address list that verifies the agent, or empty when none exists.
	Ranges string `json:"verification_list"`
	match  []string
}

// RangeList is an operator's published list of the addresses its agents use, in Google's JSON format.
type RangeList struct {
	ID       string `json:"id"`
	Operator string `json:"operator"`
	URL      string `json:"url"`
}

// RangeLists are the lists Tide fetches to verify agents. Each is {"prefixes":[{"ipv4Prefix"|"ipv6Prefix"}]}.
var RangeLists = []RangeList{
	{"google-common", "Google", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"},
	{"google-special", "Google", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"},
	{"google-user", "Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"},
	{"bing", "Microsoft", "https://www.bing.com/toolbox/bingbot.json"},
	{"openai-gptbot", "OpenAI", "https://openai.com/gptbot.json"},
	{"openai-searchbot", "OpenAI", "https://openai.com/searchbot.json"},
	{"openai-chatgpt-user", "OpenAI", "https://openai.com/chatgpt-user.json"},
	{"anthropic", "Anthropic", "https://claude.com/crawling/bots.json"},
	{"perplexity-bot", "Perplexity", "https://www.perplexity.ai/perplexitybot.json"},
	{"perplexity-user", "Perplexity", "https://www.perplexity.ai/perplexity-user.json"},
	{"apple", "Apple", "https://search.developer.apple.com/applebot.json"},
	{"duckduckgo", "DuckDuckGo", "https://duckduckgo.com/duckduckbot.json"},
	{"commoncrawl", "Common Crawl", "https://index.commoncrawl.org/ccbot.json"},
}

func ag(id, name, operator, category, purpose, ranges string, match ...string) Agent {
	if len(match) == 0 {
		match = []string{strings.ToLower(name)}
	}
	return Agent{ID: id, Name: name, Operator: operator, Category: category, Purpose: purpose, Ranges: ranges, match: match}
}

// Catalog is every agent Tide names. The first entry whose pattern the User-Agent contains wins,
// so more specific patterns come before ones they contain.
var Catalog = []Agent{
	// AI agents, after Cloudflare's AI Crawl Control reference.
	ag("gptbot", "GPTBot", "OpenAI", CatAICrawler, "Collects content to train OpenAI's models", "openai-gptbot"),
	ag("chatgpt-user", "ChatGPT-User", "OpenAI", CatAIAssistant, "Fetches pages a ChatGPT user asked about", "openai-chatgpt-user"),
	ag("oai-searchbot", "OAI-SearchBot", "OpenAI", CatAISearch, "Indexes pages for ChatGPT search", "openai-searchbot"),
	ag("claudebot", "ClaudeBot", "Anthropic", CatAICrawler, "Collects content to train Anthropic's models", "anthropic"),
	ag("claude-searchbot", "Claude-SearchBot", "Anthropic", CatAISearch, "Indexes pages for Claude's search", "anthropic"),
	ag("claude-user", "Claude-User", "Anthropic", CatAIAssistant, "Fetches pages a Claude user asked about", "anthropic"),
	ag("perplexitybot", "PerplexityBot", "Perplexity", CatAISearch, "Indexes pages for Perplexity's answers", "perplexity-bot"),
	ag("perplexity-user", "Perplexity-User", "Perplexity", CatAIAssistant, "Fetches pages a Perplexity user asked about", "perplexity-user"),
	ag("google-cloudvertexbot", "Google-CloudVertexBot", "Google", CatAICrawler, "Crawls sites for Vertex AI agents their owners build", "google-common"),
	ag("bytespider", "Bytespider", "ByteDance", CatAICrawler, "Collects content for ByteDance's models", ""),
	ag("ccbot", "CCBot", "Common Crawl", CatAICrawler, "Builds Common Crawl's open web archive, widely used to train models", "commoncrawl"),
	ag("meta-externalagent", "Meta-ExternalAgent", "Meta", CatAICrawler, "Collects content to train Meta's models", ""),
	ag("meta-externalfetcher", "Meta-ExternalFetcher", "Meta", CatAIAssistant, "Fetches pages a Meta AI user asked about", ""),
	ag("facebookbot", "FacebookBot", "Meta", CatAICrawler, "Collects content to train Meta's speech models", ""),
	ag("applebot", "Applebot", "Apple", CatAISearch, "Indexes pages for Siri, Spotlight and Apple Intelligence", "apple"),
	ag("amazonbot", "Amazonbot", "Amazon", CatAICrawler, "Collects content for Alexa and Amazon's models", ""),
	ag("duckassistbot", "DuckAssistBot", "DuckDuckGo", CatAIAssistant, "Fetches pages for DuckAssist answers", "duckduckgo"),
	ag("mistralai-user", "MistralAI-User", "Mistral", CatAIAssistant, "Fetches pages a Le Chat user asked about", ""),
	ag("cohere-ai", "cohere-ai", "Cohere", CatAICrawler, "Fetches content for Cohere's models", ""),
	ag("ai2bot", "AI2Bot", "Allen Institute for AI", CatAICrawler, "Collects content to train open models", ""),
	ag("diffbot", "Diffbot", "Diffbot", CatAICrawler, "Extracts structured data for Diffbot's knowledge graph", ""),
	ag("youbot", "YouBot", "You.com", CatAISearch, "Indexes pages for You.com's AI search", ""),
	ag("timpibot", "Timpibot", "Timpi", CatAICrawler, "Collects content for Timpi's index and models", ""),
	// Search engines. Googlebot's specific crawlers come before Googlebot itself.
	ag("googlebot-image", "Googlebot-Image", "Google", CatSearch, "Indexes images for Google Images", "google-common"),
	ag("googlebot", "Googlebot", "Google", CatSearch, "Indexes pages for Google Search", "google-common"),
	ag("google-inspectiontool", "Google-InspectionTool", "Google", CatSearch, "Search Console's testing tools", "google-common"),
	ag("googleother", "GoogleOther", "Google", CatSearch, "Google's general-purpose crawler for research and development", "google-common"),
	ag("adsbot-google", "AdsBot-Google", "Google", CatSearch, "Checks the quality of ad landing pages", "google-special"),
	ag("mediapartners-google", "Mediapartners-Google", "Google", CatSearch, "Crawls pages that show AdSense ads", "google-special"),
	ag("feedfetcher-google", "FeedFetcher-Google", "Google", CatFeedReader, "Fetches feeds for Google News and others", "google-user"),
	ag("bingbot", "bingbot", "Microsoft", CatSearch, "Indexes pages for Bing and Copilot", "bing"),
	ag("duckduckbot", "DuckDuckBot", "DuckDuckGo", CatSearch, "Indexes pages for DuckDuckGo", "duckduckgo"),
	ag("yandexbot", "YandexBot", "Yandex", CatSearch, "Indexes pages for Yandex", "", "yandexbot", "yandeximages"),
	ag("baiduspider", "Baiduspider", "Baidu", CatSearch, "Indexes pages for Baidu", ""),
	ag("petalbot", "PetalBot", "Huawei", CatSearch, "Indexes pages for Petal Search", ""),
	ag("seznambot", "SeznamBot", "Seznam", CatSearch, "Indexes pages for Seznam", ""),
	ag("yahoo-slurp", "Yahoo! Slurp", "Yahoo", CatSearch, "Indexes pages for Yahoo", "", "slurp"),
	ag("mojeekbot", "MojeekBot", "Mojeek", CatSearch, "Indexes pages for Mojeek", ""),
	// SEO and marketing.
	ag("ahrefsbot", "AhrefsBot", "Ahrefs", CatSEO, "Builds Ahrefs' link index", "", "ahrefsbot", "ahrefssiteaudit"),
	ag("semrushbot", "SemrushBot", "Semrush", CatSEO, "Builds Semrush's link index", ""),
	ag("mj12bot", "MJ12bot", "Majestic", CatSEO, "Builds Majestic's link index", ""),
	ag("dotbot", "DotBot", "Moz", CatSEO, "Builds Moz's link index", ""),
	ag("dataforseobot", "DataForSeoBot", "DataForSEO", CatSEO, "Collects SEO data", ""),
	ag("blexbot", "BLEXBot", "WebMeUp", CatSEO, "Builds a backlink index", ""),
	ag("barkrowler", "Barkrowler", "Babbar", CatSEO, "Builds an SEO graph of the web", ""),
	// Link previews.
	ag("facebookexternalhit", "facebookexternalhit", "Meta", CatSocial, "Builds link previews on Facebook, Instagram and WhatsApp", ""),
	ag("twitterbot", "Twitterbot", "X", CatSocial, "Builds link previews on X", ""),
	ag("linkedinbot", "LinkedInBot", "LinkedIn", CatSocial, "Builds link previews on LinkedIn", ""),
	ag("slackbot", "Slackbot", "Slack", CatSocial, "Builds link previews in Slack", ""),
	ag("discordbot", "Discordbot", "Discord", CatSocial, "Builds link previews in Discord", ""),
	ag("telegrambot", "TelegramBot", "Telegram", CatSocial, "Builds link previews in Telegram", ""),
	ag("whatsapp", "WhatsApp", "Meta", CatSocial, "Builds link previews in WhatsApp", "", "whatsapp"),
	ag("redditbot", "redditbot", "Reddit", CatSocial, "Builds link previews on Reddit", ""),
	ag("pinterestbot", "Pinterestbot", "Pinterest", CatSocial, "Builds pins from pages", ""),
	ag("embedly", "Embedly", "Medium", CatSocial, "Builds link previews for Embedly's customers", ""),
	// Monitoring.
	ag("uptimerobot", "UptimeRobot", "UptimeRobot", CatMonitoring, "Checks that a site is up", ""),
	ag("pingdom", "Pingdom", "SolarWinds", CatMonitoring, "Checks that a site is up", "", "pingdom"),
	ag("better-uptime", "Better Stack", "Better Stack", CatMonitoring, "Checks that a site is up", "", "betteruptime"),
	// Archives.
	ag("archive-org", "Internet Archive", "Internet Archive", CatArchiver, "Saves pages to the Wayback Machine", "", "archive.org_bot", "ia_archiver"),
	// Security scanners.
	ag("censys", "CensysInspect", "Censys", CatScanner, "Scans the internet for exposed services", "", "censysinspect"),
	ag("expanse", "Expanse", "Palo Alto Networks", CatScanner, "Scans the internet for exposed services", "", "expanse"),
	ag("internetmeasurement", "InternetMeasurement", "Driftnet", CatScanner, "Scans the internet for exposed services", "", "internetmeasurement"),
	ag("zgrab", "zgrab", "", CatScanner, "An internet-wide scanning tool", "", "zgrab"),
	ag("nmap", "Nmap", "", CatScanner, "A network scanning tool", "", "nmap"),
	ag("masscan", "masscan", "", CatScanner, "An internet-wide scanning tool", "", "masscan"),
	// Feed readers.
	ag("feedly", "Feedly", "Feedly", CatFeedReader, "Fetches feeds for Feedly's readers", ""),
	ag("inoreader", "Inoreader", "Inoreader", CatFeedReader, "Fetches feeds for Inoreader's readers", ""),
	ag("newsblur", "NewsBlur", "NewsBlur", CatFeedReader, "Fetches feeds for NewsBlur's readers", ""),
	ag("feedbin", "Feedbin", "Feedbin", CatFeedReader, "Fetches feeds for Feedbin's readers", ""),
	// Headless browsers, before the browsers' own names would match.
	ag("headless-chrome", "HeadlessChrome", "", CatHeadless, "Chrome driven by a program, such as Puppeteer or Playwright", "", "headlesschrome"),
	ag("phantomjs", "PhantomJS", "", CatHeadless, "A scriptable headless browser", ""),
	// Tools and libraries.
	ag("curl", "curl", "", CatHTTPClient, "A command-line HTTP client", "", "curl"),
	ag("wget", "Wget", "", CatHTTPClient, "A command-line HTTP client", "", "wget"),
	ag("python-requests", "python-requests", "", CatHTTPClient, "A Python HTTP library", ""),
	ag("python-httpx", "python-httpx", "", CatHTTPClient, "A Python HTTP library", ""),
	ag("aiohttp", "aiohttp", "", CatHTTPClient, "A Python HTTP library", "", "aiohttp"),
	ag("python-urllib", "Python-urllib", "", CatHTTPClient, "Python's built-in HTTP library", ""),
	ag("scrapy", "Scrapy", "", CatHTTPClient, "A Python scraping framework", "", "scrapy"),
	ag("go-http-client", "Go-http-client", "", CatHTTPClient, "Go's built-in HTTP library", ""),
	ag("okhttp", "okhttp", "", CatHTTPClient, "A Java and Kotlin HTTP library", "", "okhttp"),
	ag("apache-httpclient", "Apache-HttpClient", "", CatHTTPClient, "A Java HTTP library", ""),
	ag("java", "Java", "", CatHTTPClient, "Java's built-in HTTP library", "", "java"),
	ag("axios", "axios", "", CatHTTPClient, "A JavaScript HTTP library", "", "axios"),
	ag("node-fetch", "node-fetch", "", CatHTTPClient, "A JavaScript HTTP library", "", "node-fetch", "undici"),
	ag("libwww-perl", "libwww-perl", "", CatHTTPClient, "A Perl HTTP library", ""),
	ag("postman", "PostmanRuntime", "Postman", CatHTTPClient, "An API testing tool", "", "postmanruntime"),
}

var catalogByID = func() map[string]*Agent {
	m := make(map[string]*Agent, len(Catalog))
	for i := range Catalog {
		m[Catalog[i].ID] = &Catalog[i]
	}
	return m
}()

// AgentByID is a catalog entry, or nil.
func AgentByID(id string) *Agent { return catalogByID[id] }

// MatchAgent finds the catalog entry a User-Agent or a stored token names, and where its pattern starts.
func MatchAgent(ua string) (*Agent, int) {
	l := strings.ToLower(ua)
	for i := range Catalog {
		for _, m := range Catalog[i].match {
			if at := strings.Index(l, m); at >= 0 {
				return &Catalog[i], at
			}
		}
	}
	return nil, -1
}

// Verification results: what the agent's address says about the identity its User-Agent declares.
const (
	Verified   = "verified"   // the address is in the operator's published list
	Failed     = "failed"     // the operator publishes a list and the address isn't in it: possibly an impersonator
	Unverified = "unverified" // no list for this agent, the list isn't loaded, or no trusted address
)

// Ranges are the loaded address lists, by list ID. A list missing from the map hasn't been fetched yet.
type Ranges map[string][]netip.Prefix

// Verify checks an agent's declared identity against its operator's list.
func (r Ranges) Verify(a *Agent, ip netip.Addr, trust Trust) string {
	if a == nil || a.Ranges == "" || !ip.IsValid() || !trust.Associable() {
		return Unverified
	}
	list, ok := r[a.Ranges]
	if !ok {
		return Unverified
	}
	for _, p := range list {
		if p.Contains(ip) {
			return Verified
		}
	}
	return Failed
}

// AgentsVerifiedBy lists the agents a range list verifies.
func AgentsVerifiedBy(list string) []string {
	var out []string
	for _, a := range Catalog {
		if a.Ranges == list {
			out = append(out, a.ID)
		}
	}
	return out
}

// AIService is an AI product whose links bring visitors, recognized by its referrer host.
type AIService struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Operator string   `json:"operator"`
	Hosts    []string `json:"hosts"`
}

// AIServices are the AI products Tide recognizes as referrers. Google's AI Overviews and Bing's
// Copilot answers send search engines' own hosts, so they can't be told from search.
var AIServices = []AIService{
	{"chatgpt", "ChatGPT", "OpenAI", []string{"chatgpt.com", "chat.openai.com"}},
	{"perplexity", "Perplexity", "Perplexity", []string{"perplexity.ai"}},
	{"claude", "Claude", "Anthropic", []string{"claude.ai"}},
	{"gemini", "Gemini", "Google", []string{"gemini.google.com", "bard.google.com"}},
	{"copilot", "Microsoft Copilot", "Microsoft", []string{"copilot.microsoft.com", "copilot.cloud.microsoft"}},
	{"meta-ai", "Meta AI", "Meta", []string{"meta.ai"}},
	{"le-chat", "Le Chat", "Mistral", []string{"chat.mistral.ai"}},
	{"deepseek", "DeepSeek", "DeepSeek", []string{"chat.deepseek.com"}},
	{"grok", "Grok", "xAI", []string{"grok.com"}},
	{"you", "You.com", "You.com", []string{"you.com"}},
	{"phind", "Phind", "Phind", []string{"phind.com"}},
	{"poe", "Poe", "Quora", []string{"poe.com"}},
	{"duck-ai", "Duck.ai", "DuckDuckGo", []string{"duck.ai"}},
}

// AIServiceOf is the AI service a referrer host belongs to, or empty. Subdomains count.
func AIServiceOf(host string) string {
	if host == "" {
		return ""
	}
	for _, s := range AIServices {
		for _, h := range s.Hosts {
			if host == h || strings.HasSuffix(host, "."+h) {
				return s.ID
			}
		}
	}
	return ""
}

// AIServiceByID is an AI service, or nil.
func AIServiceByID(id string) *AIService {
	for i := range AIServices {
		if AIServices[i].ID == id {
			return &AIServices[i]
		}
	}
	return nil
}

// Client is what a User-Agent says about the software that sent a request. The string itself is never kept.
type Client struct {
	Class   string
	Token   string // the product name an automated client declares, without its version
	Browser string
	OS      string
}

// Automation markers for clients the catalog doesn't name; a marker counts only at the end of a product name.
var botMarkers = []string{"bot", "crawler", "spider", "scraper", "fetcher", "headless", "httpclient", "http-client"}

const maxTokenLen = 64

// ParseUserAgent classifies a User-Agent: a cataloged agent or a declared bot is automated, a
// mainstream browser is browser-like, anything else is other.
func ParseUserAgent(ua string) Client {
	if strings.TrimSpace(ua) == "" {
		return Client{Class: ClassUnknown}
	}
	if a, at := MatchAgent(ua); a != nil {
		return Client{Class: ClassAutomated, Token: productAt(ua, at)}
	}
	if tok := markedProduct(ua); tok != "" {
		return Client{Class: ClassAutomated, Token: tok}
	}
	l := strings.ToLower(ua)
	c := Client{Class: ClassBrowser}
	switch {
	case strings.Contains(l, "edg/") || strings.Contains(l, "edga/") || strings.Contains(l, "edgios/"):
		c.Browser = "edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		c.Browser = "opera"
	case strings.Contains(l, "samsungbrowser/"):
		c.Browser = "samsung"
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		c.Browser = "firefox"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/"):
		c.Browser = "chrome"
	case strings.Contains(l, "safari/"):
		c.Browser = "safari"
	default:
		c.Class = ClassOther
	}
	switch {
	case strings.Contains(l, "android"):
		c.OS = "android"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipad") || strings.Contains(l, "ios"):
		c.OS = "ios"
	case strings.Contains(l, "windows"):
		c.OS = "windows"
	case strings.Contains(l, "mac os") || strings.Contains(l, "macintosh"):
		c.OS = "macos"
	case strings.Contains(l, "cros"):
		c.OS = "chromeos"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		c.OS = "linux"
	}
	return c
}

// Identify names the agent behind a stored token: its catalog entry, or other_bot for a token
// the catalog doesn't know. Matching the token rather than the request lets a rebuild apply catalog changes.
func Identify(token string) (agent *Agent, category string) {
	if token == "" {
		return nil, ""
	}
	if a, _ := MatchAgent(token); a != nil {
		return a, a.Category
	}
	return nil, CatOtherBot
}

func tokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.' || b == '!'
}

// productAt is the product name around position at: the run of name characters, without a version.
func productAt(ua string, at int) string {
	lo, hi := at, at
	for lo > 0 && tokenByte(ua[lo-1]) {
		lo--
	}
	for hi < len(ua) && tokenByte(ua[hi]) {
		hi++
	}
	tok := strings.Trim(ua[lo:hi], ".-_")
	if len(tok) > maxTokenLen {
		tok = tok[:maxTokenLen]
	}
	return tok
}

// markedProduct is the first product name that ends in an automation marker, such as "ExampleBot/1.0".
func markedProduct(ua string) string {
	for i := 0; i < len(ua); {
		if !tokenByte(ua[i]) {
			i++
			continue
		}
		j := i
		for j < len(ua) && tokenByte(ua[j]) {
			j++
		}
		name := strings.ToLower(strings.Trim(ua[i:j], ".-_"))
		end := j == len(ua) || ua[j] == '/' || ua[j] == ';' || ua[j] == ')'
		if len(name) > 3 {
			for _, m := range botMarkers {
				// "bot" alone needs a separator after it: phone models end in it too.
				if strings.HasSuffix(name, m) && (end || m != "bot") {
					return productAt(ua, i)
				}
			}
		}
		i = j
	}
	return ""
}
