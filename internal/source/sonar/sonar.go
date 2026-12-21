// Package sonar reads Sonar's project metadata, GET /v1/monitor/projects, with Tide's monitor:read token:
// each service's public URL, other hostnames and analytics policy, from its compose labels.
package sonar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxBody bounds an answer; Sonar's lists every container of every project.
const maxBody = 8 << 20

// Answer is what Tide reads of Sonar's projects now. Everything else Sonar sends is ignored.
type Answer struct {
	GeneratedAt *time.Time `json:"generated_at"`
	Fresh       bool       `json:"fresh"`
	Projects    []Project  `json:"projects"`
}

// Project is one compose project, by its name.
type Project struct {
	Project  string    `json:"project"`
	Services []Service `json:"services"`
}

// Service is one compose service's labels as Sonar accepted them.
type Service struct {
	Service   string  `json:"service"`
	PublicURL *string `json:"public_url"` // nil when unset or refused
	// HostAliases is nil only from a Sonar older than v0.4.0, which reports no labels; [] when none.
	HostAliases *[]string `json:"host_aliases"`
	Analytics   *string   `json:"analytics"` // audience or operational-only; nil for an invalid label
}

// Client calls sonar-api.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// New returns a client with a bounded timeout.
func New(base, token string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// Projects reads every project's labels. An answer from a stale snapshot, or from a Sonar that
// reports no labels, is an error: the caller keeps what it last knew.
func (c *Client) Projects(ctx context.Context) (Answer, error) {
	var a Answer
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/v1/monitor/projects", nil)
	if err != nil {
		return a, fmt.Errorf("Sonar: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return a, fmt.Errorf("Sonar: can't reach %s: %w; Tide keeps the project metadata it last read", c.Base, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return a, fmt.Errorf("Sonar: refused Tide's token (401): SHARED_SONAR_TIDE_TOKEN must be the token of Sonar's tide consumer; check it in Cove, then redeploy Tide")
	case http.StatusForbidden:
		return a, fmt.Errorf("Sonar: Tide's token lacks monitor:read (403): Sonar's tide consumer needs that scope")
	case http.StatusNotFound:
		return a, fmt.Errorf("Sonar: %s has no /v1/monitor/projects (404): Tide needs Sonar v0.4.0 or later", c.Base)
	case http.StatusServiceUnavailable:
		return a, fmt.Errorf("Sonar: unavailable (503): it's starting or its database is behind; Tide retries")
	default:
		return a, fmt.Errorf("Sonar: answered %d to /v1/monitor/projects", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return a, fmt.Errorf("Sonar: reading its answer: %w", err)
	}
	if len(body) > maxBody {
		return a, fmt.Errorf("Sonar: its answer is over %d MiB, more than Tide reads", maxBody>>20)
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return a, fmt.Errorf("Sonar: its answer isn't the projects JSON Tide expects: %w", err)
	}
	if !a.Fresh || a.GeneratedAt == nil {
		at := "none"
		if a.GeneratedAt != nil {
			at = a.GeneratedAt.UTC().Format(time.RFC3339)
		}
		return a, fmt.Errorf("Sonar: its snapshot is stale (fresh: false, generated %s): its agent isn't collecting; Tide keeps the project metadata it last read", at)
	}
	for _, p := range a.Projects {
		for _, s := range p.Services {
			if s.HostAliases == nil {
				return a, fmt.Errorf("Sonar: its answer has no service labels (host_aliases): Tide needs Sonar v0.4.0 or later")
			}
		}
	}
	return a, nil
}
