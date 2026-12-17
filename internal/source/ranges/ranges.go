// Package ranges fetches the address lists operators publish for their crawlers and agents.
package ranges

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	maxBody     = 2 << 20
	maxPrefixes = 20000
)

// Client fetches lists over HTTPS with a bounded size and time.
type Client struct {
	HTTP *http.Client
	// AllowHTTP lets tests use a plain local server.
	AllowHTTP bool
}

// New returns a client that refuses redirects away from HTTPS.
func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || req.URL.Scheme != "https" {
			return fmt.Errorf("redirected to %s", req.URL.Redacted())
		}
		return nil
	}}}
}

// Fetch reads one list in the format Google, OpenAI and others share:
// {"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}.
func (c *Client) Fetch(ctx context.Context, url string) ([]netip.Prefix, error) {
	if !strings.HasPrefix(url, "https://") && !c.AllowHTTP {
		return nil, fmt.Errorf("address list %s: only https is fetched", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("address list %s: %w", url, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("address list %s: can't fetch it: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("address list %s: answered %d; the operator may have moved it", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("address list %s: reading it: %w", url, err)
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("address list %s: over %d bytes", url, maxBody)
	}
	return Parse(data)
}

// Parse reads a list; an empty or unreadable list is an error, so a broken file never replaces a good one.
func Parse(data []byte) ([]netip.Prefix, error) {
	var doc struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("address list: not the expected JSON: %w", err)
	}
	if len(doc.Prefixes) > maxPrefixes {
		return nil, fmt.Errorf("address list: %d prefixes, over the %d Tide accepts", len(doc.Prefixes), maxPrefixes)
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range doc.Prefixes {
		s := p.V4
		if s == "" {
			s = p.V6
		}
		pre, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		pre = netip.PrefixFrom(pre.Addr().Unmap(), pre.Bits()).Masked()
		if pre.Addr().Is4() && pre.Bits() < 8 || pre.Addr().Is6() && pre.Bits() < 16 {
			continue // a range this wide would verify anyone
		}
		if !seen[pre] {
			seen[pre] = true
			out = append(out, pre)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("address list: no usable prefixes")
	}
	return out, nil
}
