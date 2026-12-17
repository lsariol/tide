// Package cloudflare reads Cloudflare's Access authentication logs, sampled security events and
// sampled HTTP request analytics, read-only. It never creates jobs or routes.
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
		hint = ": check the token's permissions in the Cloudflare dashboard (Access: Audit Logs Read for Access, Analytics Read on the zone for security and edge)"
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

// SecurityFields are the fields Tide asks for.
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
	var zones []struct {
		Events []SecurityEvent `json:"firewallEventsAdaptive"`
	}
	if err := a.graphql(ctx, zone, body, &zones); err != nil {
		return nil, err
	}
	return zones[0].Events, nil
}

// graphql posts a query and decodes viewer.zones into zones; a zone the token can't read is an error.
func (a *API) graphql(ctx context.Context, zone string, body any, zones any) error {
	data, err := a.do(ctx, http.MethodPost, "/graphql", nil, body)
	if err != nil {
		return err
	}
	var env struct {
		Data struct {
			Viewer struct {
				Zones json.RawMessage `json:"zones"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("Cloudflare: the GraphQL answer isn't the expected JSON: %w", err)
	}
	if len(env.Errors) > 0 {
		msgs := make([]string, len(env.Errors))
		for i, e := range env.Errors {
			msgs[i] = e.Message
		}
		return &APIError{Status: http.StatusOK, Messages: msgs}
	}
	raw := env.Data.Viewer.Zones
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
		return &APIError{Status: http.StatusForbidden, Messages: []string{"the token can't read zone " + zone}}
	}
	if err := json.Unmarshal(raw, zones); err != nil {
		return fmt.Errorf("Cloudflare: the GraphQL answer isn't the expected JSON: %w", err)
	}
	return nil
}

// EdgeGroup is one group of Cloudflare's sampled HTTP request analytics. Count and Bytes are
// Cloudflare's estimates, extrapolated from its sample; SampleInterval is the group's mean sampling.
type EdgeGroup struct {
	Hour           time.Time
	Host           string
	UserAgent      string // used to classify, then dropped
	Path           string
	Status         int
	CacheStatus    string
	Count          int64
	Bytes          int64
	SampleInterval float64
}

const edgeQuery = `query TideEdgeTraffic($zoneTag: string, $filter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject, $limit: uint64!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      httpRequestsAdaptiveGroups(filter: $filter, limit: $limit, orderBy: [count_DESC]) {
        count
        avg { sampleInterval }
        sum { edgeResponseBytes }
        dimensions { datetimeHour clientRequestHTTPHost userAgent edgeResponseStatus cacheStatus%s }
      }
    }
  }
}`

// EdgeTraffic reads hourly groups of visitor requests ("eyeball": not Cloudflare's own) in
// [from, to), largest first, up to limit. Without paths the groups are fewer, for busy hours.
func (a *API) EdgeTraffic(ctx context.Context, zone string, from, to time.Time, limit int, paths bool) ([]EdgeGroup, error) {
	extra := ""
	if paths {
		extra = " clientRequestPath"
	}
	body := map[string]any{
		"query": fmt.Sprintf(edgeQuery, extra),
		"variables": map[string]any{
			"zoneTag": zone,
			"limit":   limit,
			"filter": map[string]any{
				"datetime_geq":  from.UTC().Format(time.RFC3339),
				"datetime_lt":   to.UTC().Format(time.RFC3339),
				"requestSource": "eyeball",
			},
		},
	}
	var zones []struct {
		Groups []struct {
			Count int64 `json:"count"`
			Avg   struct {
				SampleInterval float64 `json:"sampleInterval"`
			} `json:"avg"`
			Sum struct {
				EdgeResponseBytes int64 `json:"edgeResponseBytes"`
			} `json:"sum"`
			Dimensions struct {
				Hour        time.Time `json:"datetimeHour"`
				Host        string    `json:"clientRequestHTTPHost"`
				UserAgent   string    `json:"userAgent"`
				Status      int       `json:"edgeResponseStatus"`
				CacheStatus string    `json:"cacheStatus"`
				Path        string    `json:"clientRequestPath"`
			} `json:"dimensions"`
		} `json:"httpRequestsAdaptiveGroups"`
	}
	if err := a.graphql(ctx, zone, body, &zones); err != nil {
		return nil, err
	}
	out := make([]EdgeGroup, 0, len(zones[0].Groups))
	for _, g := range zones[0].Groups {
		d := g.Dimensions
		out = append(out, EdgeGroup{Hour: d.Hour.UTC(), Host: d.Host, UserAgent: d.UserAgent, Path: d.Path, Status: d.Status,
			CacheStatus: d.CacheStatus, Count: g.Count, Bytes: g.Sum.EdgeResponseBytes, SampleInterval: g.Avg.SampleInterval})
	}
	return out, nil
}
