package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/store"
)

// Limits on every query.
const (
	DefaultLimit = 100
	MaxLimit     = 500
	MaxRange     = 366 * 24 * time.Hour
	maxHourRange = 31 * 24 * time.Hour
	queryTimeout = 10 * time.Second
	concurrent   = 8
	maxHosts     = 100
)

// Auditor records who read visitor detail; Tide refuses the read if it can't.
type Auditor func(ctx context.Context, consumer, action, subject string) error

// Options configure the server.
type Options struct {
	Engine *analytics.Engine
	Health *health.Registry
	Ready  func(context.Context) error
	// Available is false until the database is migrated and the engine can query it.
	Available func() bool
	// Hold refuses every /v1 answer with on_hold, while a restore is cleaned up.
	Hold    bool
	Audit   Auditor
	Storage config.Storage
	// Verify says whether agents are verified against their operators' lists, for /v1/catalog.
	Verify  bool
	Version string
	Getenv  func(string) string
	Log     *slog.Logger
	Now     func() time.Time
}

// Server answers the API.
type Server struct {
	opts  Options
	creds []credential
	sem   chan struct{}
	mux   *http.ServeMux
}

// New checks the consumer tokens and builds the routes.
func New(opts Options) (*Server, error) {
	creds, err := loadCredentials(opts.Getenv, consumers)
	if err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Server{opts: opts, creds: creds, sem: make(chan struct{}, concurrent), mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /readyz", s.readyz)
	for _, ep := range s.endpoints() {
		s.mux.Handle("GET "+ep.Path, s.wrap(ep))
	}
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "the API is read-only: use GET")
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint; GET /v1/openapi.json lists them")
	})
	return s, nil
}

// Consumers names the consumers whose tokens are set.
func (s *Server) Consumers() []string {
	out := make([]string, len(s.creds))
	for i, c := range s.creds {
		out[i] = c.consumer.Name
	}
	return out
}

// ServeHTTP times every answer for /v1/status.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.mux.ServeHTTP(rec, r)
	if s.opts.Health != nil && strings.HasPrefix(r.URL.Path, "/v1/") {
		s.opts.Health.ObserveRequest(time.Since(start), rec.status)
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// endpoint is one route: its scope, the parameters it accepts and what it answers.
type endpoint struct {
	Path     string
	Scope    scope
	Params   []string
	Range    time.Duration // the default range; 0 for none
	HostList bool          // host takes several names, separated by commas
	Summary  string
	Response any
	handle   func(ctx context.Context, r *http.Request, c consumer, f analytics.Filter) (any, *analytics.Range, []string, error)
}

var (
	rangeParams  = []string{"from", "to"}
	commonParams = []string{"from", "to", "project", "service", "host", "source", "event", "action"}
	pageParams   = []string{"limit", "cursor"}
	clientParams = []string{"traffic", "agent", "category", "verification"}
)

// Traffic classes a request can be filtered by.
var trafficValues = []string{"browser", "automated", "other", "unknown"}

// categoryValues are the agent categories a filter takes, and ai for the three AI ones.
var categoryValues = func() []string {
	out := []string{"ai"}
	for _, c := range domain.Categories {
		out = append(out, c.ID)
	}
	return out
}()

func oneOf(v string, list []string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}

func params(groups ...[]string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// apiError is an answer with an error code.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

func bad(code, format string, args ...any) *apiError {
	return &apiError{status: http.StatusBadRequest, code: code, message: fmt.Sprintf(format, args...)}
}

var (
	labelPattern = regexp.MustCompile(`^[A-Za-z0-9_.:\-]{1,128}$`)
	idPattern    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// parseFilter checks the query against the endpoint's allowlist and bounds.
func (s *Server) parseFilter(ctx context.Context, r *http.Request, ep endpoint) (analytics.Filter, error) {
	q := r.URL.Query()
	allowed := map[string]bool{}
	for _, p := range ep.Params {
		allowed[p] = true
	}
	for k, v := range q {
		if !allowed[k] {
			return analytics.Filter{}, bad("unknown_parameter", "%s doesn't take %q; it takes: %s", ep.Path, k, strings.Join(ep.Params, ", "))
		}
		if len(v) > 1 {
			return analytics.Filter{}, bad("invalid_parameter", "%s is given more than once", k)
		}
	}
	f := analytics.Filter{Limit: DefaultLimit, Order: "desc"}
	now := s.opts.Now().UTC()
	if ep.Range > 0 {
		f.To = now
		if v := q.Get("to"); v != "" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return f, bad("invalid_range", "to must be an RFC 3339 time, such as 2026-12-15T00:00:00Z")
			}
			f.To = t.UTC()
		}
		f.From = f.To.Add(-ep.Range)
		if v := q.Get("from"); v != "" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return f, bad("invalid_range", "from must be an RFC 3339 time, such as 2026-12-14T00:00:00Z")
			}
			f.From = t.UTC()
		}
		if !f.From.Before(f.To) {
			return f, bad("invalid_range", "from must be before to: the range is [from, to)")
		}
		if f.To.Sub(f.From) > MaxRange {
			return f, bad("invalid_range", "the range is at most 366 days")
		}
	}
	for _, name := range []string{"service", "host", "source", "event", "action"} {
		v := q.Get(name)
		if name == "host" && ep.HostList {
			continue
		}
		if v != "" && !labelPattern.MatchString(v) {
			return f, bad("invalid_parameter", "%s must be up to 128 letters, digits, _, ., : or -", name)
		}
	}
	f.Service, f.Host, f.Source, f.Event, f.Action = q.Get("service"), strings.ToLower(q.Get("host")), q.Get("source"), q.Get("event"), q.Get("action")
	if ep.HostList && q.Has("host") {
		f.Host = ""
		seen := map[string]bool{}
		for _, h := range strings.Split(q.Get("host"), ",") {
			if !labelPattern.MatchString(h) {
				return f, bad("invalid_parameter", "host must be host names separated by commas, each up to 128 letters, digits, _, ., : or -")
			}
			if h = domain.CleanHost(h); !seen[h] {
				seen[h] = true
				f.Hosts = append(f.Hosts, h)
			}
		}
		if len(f.Hosts) > maxHosts {
			return f, bad("invalid_parameter", "host takes at most %d names; leave it out for every host", maxHosts)
		}
	}
	if v := q.Get("project"); v != "" {
		if !labelPattern.MatchString(v) {
			return f, bad("invalid_parameter", "project must be a project ID or alias")
		}
		id, err := s.opts.Engine.ResolveProject(ctx, v)
		if errors.Is(err, analytics.ErrNotFound) {
			return f, &apiError{status: http.StatusNotFound, code: "not_found", message: "no project has that ID or alias"}
		}
		if err != nil {
			return f, err
		}
		f.Project = id
	}
	for _, name := range []string{"visitor", "session"} {
		if v := q.Get(name); v != "" && !idPattern.MatchString(v) {
			return f, bad("invalid_parameter", "%s must be an ID as the API gives it", name)
		}
	}
	f.Visitor, f.Session = q.Get("visitor"), q.Get("session")
	if v := q.Get("kind"); v != "" {
		switch v {
		case "http", "auth", "security", "custom":
			f.Kind = v
		default:
			return f, bad("invalid_parameter", "kind must be http, auth, security or custom")
		}
	}
	if v := q.Get("traffic"); v != "" {
		if !oneOf(v, trafficValues) {
			return f, bad("invalid_parameter", "traffic must be %s", strings.Join(trafficValues, ", "))
		}
		f.Traffic = v
	}
	if v := q.Get("agent"); v != "" {
		if domain.AgentByID(v) == nil {
			return f, bad("invalid_parameter", "agent must be an agent ID from GET /v1/catalog")
		}
		f.Agent = v
	}
	if v := q.Get("category"); v != "" {
		if !oneOf(v, categoryValues) {
			return f, bad("invalid_parameter", "category must be ai or an agent category from GET /v1/catalog")
		}
		f.Category = v
	}
	if v := q.Get("verification"); v != "" {
		if !oneOf(v, []string{domain.Verified, domain.Failed, domain.Unverified}) {
			return f, bad("invalid_parameter", "verification must be verified, failed or unverified")
		}
		f.Verification = v
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxLimit {
			return f, bad("invalid_parameter", "limit must be a number from 1 to %d", MaxLimit)
		}
		f.Limit = n
	}
	if v := q.Get("cursor"); v != "" {
		if len(v) > 512 {
			return f, bad("invalid_cursor", "cursor isn't one this API gave out")
		}
		f.Cursor = v
	}
	if v := q.Get("order"); v != "" {
		if v != "asc" && v != "desc" {
			return f, bad("invalid_parameter", "order must be asc or desc")
		}
		f.Order = v
	}
	if v := q.Get("bucket"); v != "" {
		switch v {
		case "hour":
			if f.To.Sub(f.From) > maxHourRange {
				return f, bad("invalid_parameter", "bucket=hour allows a range of at most 31 days; use day or month")
			}
		case "day", "month":
		default:
			return f, bad("invalid_parameter", "bucket must be hour, day or month")
		}
		f.Bucket = v
	}
	return f, nil
}

// wrap authenticates, checks the scope and parameters, bounds the work and writes the envelope.
func (s *Server) wrap(ep endpoint) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "send Authorization: Bearer <token> with this consumer's token")
			return
		}
		c, ok := identify(s.creds, strings.TrimSpace(token))
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "the token isn't any consumer's")
			return
		}
		if ep.Scope != "" && !c.may(ep.Scope) {
			writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("this consumer lacks %s", ep.Scope))
			return
		}
		if s.opts.Hold {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusServiceUnavailable, "on_hold", "Tide is on hold for maintenance: it serves no data until hold is off in its settings")
			return
		}
		if s.opts.Available != nil && !s.opts.Available() {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "unavailable", "Tide is starting: its database isn't ready yet")
			return
		}
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-time.After(250 * time.Millisecond):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many queries at once; retry in a second")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		f, err := s.parseFilter(ctx, r, ep)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		data, rng, kinds, err := ep.handle(ctx, r, c, f)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ep.Path == "/v1/openapi.json" {
			writeJSON(w, http.StatusOK, data)
			return
		}
		env := analytics.Envelope{Schema: analytics.SchemaVersion, Data: data, Range: rng, GeneratedAt: s.opts.Now().UTC()}
		covFrom, covTo := f.From, f.To
		if rng == nil {
			covTo = s.opts.Now().UTC()
			covFrom = covTo.Add(-time.Hour)
		}
		if env.Coverage, err = s.opts.Engine.Coverage(ctx, analytics.Scope{From: covFrom, To: covTo, Project: f.Project, Kinds: kinds}); err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, env)
	})
}

// fail maps an error to its answer; database trouble is 503 and logged without the query's values.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		writeError(w, ae.status, ae.code, ae.message)
	case errors.Is(err, analytics.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "nothing has that ID")
	case errors.Is(err, analytics.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "invalid_cursor", "cursor isn't one this API gave out for this list; start again without it")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusServiceUnavailable, "timeout", "the query took too long; narrow the range or filters")
	default:
		if s.opts.Log != nil {
			s.opts.Log.Error("query failed", "component", "api", "path", r.URL.Path, "err", err)
		}
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the database couldn't answer; try again shortly")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ErrorBody is every error's shape.
type ErrorBody struct {
	Error struct {
		Code    string `json:"code" enum:"unauthorized|forbidden|unknown_parameter|invalid_parameter|invalid_range|invalid_cursor|not_found|method_not_allowed|rate_limited|unavailable|on_hold|timeout"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var b ErrorBody
	b.Error.Code, b.Error.Message = code, message
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, b)
}

// Health is /healthz's answer.
type Health struct {
	Status  string `json:"status" enum:"ok"`
	Version string `json:"version"`
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, Health{Status: "ok", Version: s.opts.Version})
}

// ReasonStarting is /readyz's reason until migrations have finished and the database pools are open.
const ReasonStarting = "starting"

// ReasonHold is /readyz's reason once started with hold on: up and migrated, but serving nothing.
const ReasonHold = "on_hold"

// Readiness is /readyz's answer: the database, its schema and the read path, whatever the sources do.
type Readiness struct {
	Status string `json:"status" enum:"ready|not_ready"`
	Reason string `json:"reason,omitempty"`
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	// "starting" means never ready since the process began: the healthcheck fails on it, and only on it.
	if s.opts.Ready == nil || (s.opts.Available != nil && !s.opts.Available()) {
		writeJSON(w, http.StatusServiceUnavailable, Readiness{Status: "not_ready", Reason: ReasonStarting})
		return
	}
	if err := s.opts.Ready(ctx); err != nil {
		reason := "the database isn't reachable"
		if errors.Is(err, store.ErrSchemaBehind) {
			reason = "the database schema is behind this version"
		}
		writeJSON(w, http.StatusServiceUnavailable, Readiness{Status: "not_ready", Reason: reason})
		return
	}
	if s.opts.Hold {
		writeJSON(w, http.StatusServiceUnavailable, Readiness{Status: "not_ready", Reason: ReasonHold})
		return
	}
	writeJSON(w, http.StatusOK, Readiness{Status: "ready"})
}

func rangeOf(f analytics.Filter) *analytics.Range {
	return &analytics.Range{From: f.From, To: f.To, Bucket: f.Bucket}
}
