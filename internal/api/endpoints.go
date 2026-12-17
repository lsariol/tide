package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/domain"
)

// endpoints is the API's one table: routes, scopes, parameters, defaults and response types.
func (s *Server) endpoints() []endpoint {
	day, week := 24*time.Hour, 7*24*time.Hour
	en := s.opts.Engine
	return []endpoint{
		{Path: "/v1/openapi.json", Summary: "This API's OpenAPI 3.1 description", Response: map[string]any{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				return OpenAPI(s.endpoints()), nil, nil, nil
			}},
		{Path: "/v1/status", Scope: statusRead, Summary: "Counters, source and lease health, gaps, storage level and what needs attention", Response: analytics.Status{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				st, err := en.Status(ctx, s.opts.Health, s.opts.Version, s.opts.Storage)
				return st, nil, nil, err
			}},
		{Path: "/v1/sources", Scope: statusRead, Summary: "Each source partition: capability, state, position, delay, backfill progress, durable and runtime counters", Response: []analytics.SourceStatus{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				st, err := en.SourceStates(ctx, s.opts.Health)
				return st, nil, nil, err
			}},
		{Path: "/v1/storage", Scope: statusRead, Summary: "Database size, categories, growth, projections and the oldest data", Response: analytics.Storage{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				st, err := en.Storage(ctx, s.opts.Storage)
				return st, nil, nil, err
			}},
		{Path: "/v1/overview", Scope: analyticsRead, Params: params(commonParams, []string{"bucket"}), Range: week,
			Summary: "Requests by traffic class, browser-like engagement, automated traffic, AI referrals and edge estimates, with the previous period and a trend", Response: analytics.Overview{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				o, err := en.Overview(ctx, f)
				return o, rangeOf(f), nil, err
			}},
		{Path: "/v1/traffic", Scope: analyticsRead, Params: params(commonParams, clientParams, []string{"bucket"}), Range: week,
			Summary: "Requests per bucket, methods, statuses, traffic classes, origin latency, bytes, audience, routes and the edge's estimate", Response: analytics.Traffic{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				t, err := en.Traffic(ctx, f)
				return t, rangeOf(f), nil, err
			}},
		{Path: "/v1/hosts", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "host", "bucket"}), Range: week, HostList: true,
			Summary:  "Operational traffic: every hostname and project with all collected requests, excluded ones included by reason, statuses, bytes and trends, at the edge (imported history before Tide's own) and the origin",
			Response: analytics.Hosts{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Hosts(ctx, f)
				return v, rangeOf(f), []string{domain.SourceBlackbox, domain.SourceEdge}, err
			}},
		{Path: "/v1/projects", Scope: analyticsRead, Params: rangeParams, Range: week,
			Summary: "Every project with its aliases, hosts, services and counts", Response: []analytics.ProjectSummary{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				p, err := en.Projects(ctx, f)
				return p, rangeOf(f), nil, err
			}},
		{Path: "/v1/projects/{id}", Scope: analyticsRead, Params: params(rangeParams, []string{"bucket"}), Range: week,
			Summary: "One project's statistics, traffic and custom events", Response: analytics.ProjectDetail{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				id := r.PathValue("id")
				if !labelPattern.MatchString(id) {
					return nil, nil, nil, analytics.ErrNotFound
				}
				pid, err := en.ResolveProject(ctx, id)
				if err != nil {
					return nil, nil, nil, err
				}
				f.Project = pid
				p, err := en.Project(ctx, f)
				return p, rangeOf(f), nil, err
			}},
		{Path: "/v1/visitors", Scope: analyticsRead, Params: params(commonParams, clientParams, pageParams), Range: week,
			Summary: "Visitors active in the range under opaque labels, most recent first", Response: analytics.List[analytics.Visitor]{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.VisitorList(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/visitors/{id}", Scope: visitorDetail, Summary: "One visitor with its observed addresses and recent sessions; every read is audited",
			Response: analytics.VisitorDetail{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				id := r.PathValue("id")
				if !idPattern.MatchString(id) {
					return nil, nil, nil, analytics.ErrNotFound
				}
				d, err := en.VisitorDetail(ctx, id)
				if err != nil {
					return nil, nil, nil, err
				}
				if s.opts.Audit == nil {
					return nil, nil, nil, fmt.Errorf("api: no audit trail, so visitor detail is off")
				}
				if err := s.opts.Audit(ctx, c.Name, "visitor_detail", id); err != nil {
					return nil, nil, nil, fmt.Errorf("api: recording the audit entry: %w", err)
				}
				return d, nil, nil, nil
			}},
		{Path: "/v1/sessions", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "visitor", "traffic", "agent"}, pageParams), Range: week,
			Summary: "Sessions that started in the range, newest first", Response: analytics.List[analytics.SessionSummary]{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.SessionList(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/sessions/{id}", Scope: analyticsRead, Summary: "One session's ordered timeline, referrer evidence and transitions",
			Response: analytics.SessionDetail{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				id := r.PathValue("id")
				if !idPattern.MatchString(id) {
					return nil, nil, nil, analytics.ErrNotFound
				}
				d, err := en.SessionDetail(ctx, id)
				return d, nil, nil, err
			}},
		{Path: "/v1/events", Scope: analyticsRead, Params: params(commonParams, clientParams, pageParams, []string{"order", "kind", "visitor", "session"}), Range: day,
			Summary: "Safe normalized events with source references and visitor and session IDs", Response: analytics.List[analytics.Event]{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Events(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/referrals", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "host"}), Range: week,
			Summary: "AI, external and internal referrers, landing pages and direct or unknown sessions, for browser-like traffic", Response: analytics.Referrals{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Referrals(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/transitions", Scope: analyticsRead, Params: params(rangeParams, []string{"project"}), Range: week,
			Summary: "Directed moves between projects and hosts in browser-like sessions, observed referrer versus inferred, and visitor overlap", Response: analytics.Transitions{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Transitions(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/agents", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "host", "category", "verification", "bucket"}), Range: week,
			Summary: "Automated traffic by category, operator and agent: verification, statuses, projects, paths, bytes, trend and the edge's estimate", Response: analytics.Agents{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Agents(ctx, f)
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/agents/{id}", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "host", "verification", "bucket"}), Range: week,
			Summary: "One agent's requests: paths, projects, statuses, trend, edge estimate and recent requests", Response: analytics.AgentDetail{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Agent(ctx, f, r.PathValue("id"))
				return v, rangeOf(f), nil, err
			}},
		{Path: "/v1/catalog", Scope: analyticsRead, Summary: "The agents, AI referrers and categories Tide recognizes, and each verification list's state",
			Response: analytics.Catalog{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Catalog(ctx, s.opts.Verify)
				return v, nil, nil, err
			}},
		{Path: "/v1/security", Scope: analyticsRead, Params: params(rangeParams, []string{"project", "host"}), Range: week,
			Summary: "Access decisions and sampled security actions with their visitor associations", Response: analytics.Security{},
			handle: func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error) {
				v, err := en.Security(ctx, f)
				return v, rangeOf(f), []string{"cloudflare"}, err
			}},
	}
}
