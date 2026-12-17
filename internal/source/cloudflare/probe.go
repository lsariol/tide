package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Finding is one line of a read-only capability check.
type Finding struct {
	Check  string
	OK     bool
	Detail string
}

// ProbeAccess checks the Access logs: readable, and how far back the oldest entry is.
func ProbeAccess(ctx context.Context, a *API, account string, now time.Time) []Finding {
	var out []Finding
	recent, err := a.AccessRequests(ctx, account, now.Add(-24*time.Hour), now, 1, 1)
	if err != nil {
		return append(out, Finding{"access: read the last 24 hours", false, err.Error()})
	}
	out = append(out, Finding{"access: read the last 24 hours", true, fmt.Sprintf("readable, %d entries in a one-entry test page", len(recent))})
	old, err := a.AccessRequests(ctx, account, now.Add(-400*24*time.Hour), now, 1, 1)
	switch {
	case err != nil:
		out = append(out, Finding{"access: oldest available entry", false, err.Error()})
	case len(old) == 0:
		out = append(out, Finding{"access: oldest available entry", true, "none: no entries at all, so retention can't be measured yet"})
	default:
		age := now.Sub(old[0].CreatedAt).Round(time.Hour)
		out = append(out, Finding{"access: oldest available entry", true, fmt.Sprintf("%s old (%s): the effective retention is at least this", age, old[0].CreatedAt.UTC().Format(time.RFC3339))})
	}
	return out
}

// ProbeSecurity checks a zone's plan, the dataset's limits and that every field Tide asks for exists.
func ProbeSecurity(ctx context.Context, a *API, zone string, now time.Time) []Finding {
	var out []Finding
	data, err := a.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zone), nil, nil)
	if err != nil {
		out = append(out, Finding{"security: zone " + zone + " plan", false, err.Error()})
	} else {
		var z struct {
			Result struct {
				Name string `json:"name"`
				Plan struct {
					Name string `json:"name"`
				} `json:"plan"`
			} `json:"result"`
		}
		_ = json.Unmarshal(data, &z)
		out = append(out, Finding{"security: zone " + zone + " plan", true, z.Result.Plan.Name})
	}
	settings := map[string]any{"query": `query TideProbe($zoneTag: string) { viewer { zones(filter: {zoneTag: $zoneTag}) {
		settings { firewallEventsAdaptive { maxDuration maxPageSize notOlderThan enabled } } } } }`,
		"variables": map[string]any{"zoneTag": zone}}
	data, err = a.do(ctx, http.MethodPost, "/graphql", nil, settings)
	if err != nil {
		out = append(out, Finding{"security: dataset limits", false, err.Error()})
	} else {
		out = append(out, Finding{"security: dataset limits", !strings.Contains(string(data), `"errors":[{`), compact(data)})
	}
	intro := map[string]any{"query": `{ __type(name: "ZoneFirewallEventsAdaptive") { fields { name } } }`}
	data, err = a.do(ctx, http.MethodPost, "/graphql", nil, intro)
	if err != nil {
		return append(out, Finding{"security: fields", false, err.Error()})
	}
	var t struct {
		Data struct {
			Type *struct {
				Fields []struct {
					Name string `json:"name"`
				} `json:"fields"`
			} `json:"__type"`
		} `json:"data"`
	}
	_ = json.Unmarshal(data, &t)
	if t.Data.Type == nil {
		return append(out, Finding{"security: fields", false, "introspection didn't return the type; check the field list by hand"})
	}
	have := map[string]bool{}
	for _, f := range t.Data.Type.Fields {
		have[f.Name] = true
	}
	var missing []string
	for _, f := range SecurityFields {
		if !have[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		out = append(out, Finding{"security: fields", false, "missing: " + strings.Join(missing, ", ")})
	} else {
		out = append(out, Finding{"security: fields", true, fmt.Sprintf("all %d present", len(SecurityFields))})
	}
	if _, err := a.SecurityEvents(ctx, zone, now.Add(-time.Hour), now, 1); err != nil {
		out = append(out, Finding{"security: read the last hour", false, err.Error()})
	} else {
		out = append(out, Finding{"security: read the last hour", true, "readable"})
	}
	return out
}

func compact(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
