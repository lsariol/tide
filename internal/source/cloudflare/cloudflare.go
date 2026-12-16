// Package cloudflare reads Cloudflare's Access authentication logs and sampled security
// events, read-only, and parses HTTP Logpush lines for fixtures. It never creates jobs or routes.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxBody = 32 << 20

// API is a read-only Cloudflare API client with one token.
type API struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// New returns a client with a bounded timeout.
func New(base, token string) *API {
	return &API{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 45 * time.Second}}
}

// RateLimited is a 429: wait at least RetryAfter.
type RateLimited struct{ RetryAfter time.Duration }

func (e *RateLimited) Error() string {
	return fmt.Sprintf("Cloudflare: rate limited; retry after %s", e.RetryAfter)
}

// APIError is an answer Cloudflare refused, with its codes and messages (never the token).
type APIError struct {
	Status   int
	Messages []string
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Messages, "; ")
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	hint := ""
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		hint = ": check the token's permissions with tide probe"
	}
	return fmt.Sprintf("Cloudflare: %d: %s%s", e.Status, msg, hint)
}

// Inaccessible reports an error that means the source can't be read with this token or plan.
func Inaccessible(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden)
}

func (a *API) do(ctx context.Context, method, path string, q url.Values, body any) ([]byte, error) {
	u := a.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare: can't reach the API: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("Cloudflare: reading the answer: %w", err)
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("Cloudflare: the answer is over %d bytes", maxBody)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		wait := time.Minute
		if s := resp.Header.Get("Retry-After"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n >= 0 {
				wait = time.Duration(n) * time.Second
			}
		}
		return nil, &RateLimited{RetryAfter: wait}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{Status: resp.StatusCode, Messages: messages(data)}
	}
	return data, nil
}

// messages pulls error texts from either the v4 envelope or a GraphQL answer.
func messages(data []byte) []string {
	var env struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(data, &env)
	var out []string
	for _, e := range env.Errors {
		if e.Code != 0 {
			out = append(out, fmt.Sprintf("%d %s", e.Code, e.Message))
		} else {
			out = append(out, e.Message)
		}
	}
	return out
}

// AccessEvent is one Access authentication decision. user_email is never decoded.
type AccessEvent struct {
	Action     string    `json:"action"`
	Allowed    bool      `json:"allowed"`
	AppDomain  string    `json:"app_domain"`
	AppUID     string    `json:"app_uid"`
	Connection string    `json:"connection"`
	CreatedAt  time.Time `json:"created_at"`
	IPAddress  string    `json:"ip_address"`
	RayID      string    `json:"ray_id"`
}

// AccessRequests reads one page of Access authentication logs, oldest first, within [since, until].
func (a *API) AccessRequests(ctx context.Context, account string, since, until time.Time, page, perPage int) ([]AccessEvent, error) {
	q := url.Values{
		"since":     {since.UTC().Format(time.RFC3339)},
		"until":     {until.UTC().Format(time.RFC3339)},
		"direction": {"asc"},
		"page":      {strconv.Itoa(page)},
		"per_page":  {strconv.Itoa(perPage)},
		"limit":     {strconv.Itoa(perPage)},
	}
	data, err := a.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(account)+"/access/logs/access_requests", q, nil)
	if err != nil {
		return nil, err
	}
	var env struct {
		Success bool          `json:"success"`
		Result  []AccessEvent `json:"result"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("Cloudflare: the Access logs answer isn't the expected JSON: %w", err)
	}
	if !env.Success {
		return nil, &APIError{Status: http.StatusOK, Messages: messages(data)}
	}
	return env.Result, nil
}

// SecurityEvent is one sampled security action from firewallEventsAdaptive.
type SecurityEvent struct {
	Action               string    `json:"action"`
	ClientIP             string    `json:"clientIP"`
	Host                 string    `json:"clientRequestHTTPHost"`
	Method               string    `json:"clientRequestHTTPMethodName"`
	Path                 string    `json:"clientRequestPath"`
	Datetime             time.Time `json:"datetime"`
	RayName              string    `json:"rayName"`
	RuleID               string    `json:"ruleId"`
	Source               string    `json:"source"`
	SampleInterval       int       `json:"sampleInterval"`
	EdgeResponseStatus   int       `json:"edgeResponseStatus"`
	OriginResponseStatus int       `json:"originResponseStatus"`
	Country              string    `json:"clientCountryName"`
	UserAgent            string    `json:"userAgent"`
	MatchIndex           int       `json:"matchIndex"`
}

// SecurityFields are the fields Tide asks for; tide probe checks each exists for the zone.
var SecurityFields = []string{"action", "clientIP", "clientRequestHTTPHost", "clientRequestHTTPMethodName",
	"clientRequestPath", "datetime", "rayName", "ruleId", "source", "sampleInterval", "edgeResponseStatus",
	"originResponseStatus", "clientCountryName", "userAgent", "matchIndex"}

const securityQuery = `query TideSecurityEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: uint64!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: $limit, orderBy: [datetime_ASC]) {
        %s
      }
    }
  }
}`

// SecurityEvents reads sampled security events in [from, to), oldest first, up to limit.
func (a *API) SecurityEvents(ctx context.Context, zone string, from, to time.Time, limit int) ([]SecurityEvent, error) {
	body := map[string]any{
		"query": fmt.Sprintf(securityQuery, strings.Join(SecurityFields, "\n        ")),
		"variables": map[string]any{
			"zoneTag": zone,
			"limit":   limit,
			"filter": map[string]any{
				"datetime_geq": from.UTC().Format(time.RFC3339),
				"datetime_lt":  to.UTC().Format(time.RFC3339),
			},
		},
	}
	data, err := a.do(ctx, http.MethodPost, "/graphql", nil, body)
	if err != nil {
		return nil, err
	}
	var env struct {
		Data struct {
			Viewer struct {
				Zones []struct {
					Events []SecurityEvent `json:"firewallEventsAdaptive"`
				} `json:"zones"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("Cloudflare: the GraphQL answer isn't the expected JSON: %w", err)
	}
	if len(env.Errors) > 0 {
		msgs := make([]string, len(env.Errors))
		for i, e := range env.Errors {
			msgs[i] = e.Message
		}
		return nil, &APIError{Status: http.StatusOK, Messages: msgs}
	}
	if len(env.Data.Viewer.Zones) == 0 {
		return nil, &APIError{Status: http.StatusForbidden, Messages: []string{"the token can't read zone " + zone}}
	}
	return env.Data.Viewer.Zones[0].Events, nil
}

// LogpushRequest is the subset of an http_requests Logpush line Tide would read, with RFC 3339 times.
type LogpushRequest struct {
	RayID                    string    `json:"RayID"`
	EdgeStartTimestamp       time.Time `json:"EdgeStartTimestamp"`
	ClientIP                 string    `json:"ClientIP"`
	ClientRequestHost        string    `json:"ClientRequestHost"`
	ClientRequestMethod      string    `json:"ClientRequestMethod"`
	ClientRequestPath        string    `json:"ClientRequestPath"`
	ClientRequestReferer     string    `json:"ClientRequestReferer"`
	ClientRequestUserAgent   string    `json:"ClientRequestUserAgent"`
	EdgeResponseStatus       int       `json:"EdgeResponseStatus"`
	OriginResponseStatus     int       `json:"OriginResponseStatus"`
	EdgeResponseBytes        int64     `json:"EdgeResponseBytes"`
	EdgeResponseContentType  string    `json:"EdgeResponseContentType"`
	CacheCacheStatus         string    `json:"CacheCacheStatus"`
	OriginResponseDurationMs int64     `json:"OriginResponseDurationMs"`
	SecurityAction           string    `json:"SecurityAction"`
	ClientCountry            string    `json:"ClientCountry"`
	ZoneName                 string    `json:"ZoneName"`
}

// ParseLogpushLine reads one NDJSON line; unknown fields are ignored, never stored.
func ParseLogpushLine(line []byte) (LogpushRequest, error) {
	var r LogpushRequest
	if err := json.Unmarshal(line, &r); err != nil {
		return r, fmt.Errorf("Logpush: a line isn't JSON: %w", err)
	}
	if r.RayID == "" || r.EdgeStartTimestamp.IsZero() {
		return r, errors.New("Logpush: a line lacks RayID or EdgeStartTimestamp")
	}
	return r, nil
}
