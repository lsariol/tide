// Package health keeps runtime state: each source's progress since the process started, and API timings.
package health

import (
	"slices"
	"sort"
	"sync"
	"time"
)

// Source is one source's runtime state. Counters reset when the process restarts.
type Source struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	DisabledReason string `json:"disabled_reason,omitempty"`
	State          string `json:"state" enum:"starting|running|catching_up|degraded|disabled|misconfigured|stopped"`
	Note           string `json:"note,omitempty"`
	// Warnings are problems a working source found in what it read, such as a label it couldn't use.
	Warnings []string `json:"warnings,omitempty"`
	// LastError is the failure the source is retrying; empty once it succeeds again. LastErrorAt stays.
	LastError     string     `json:"last_error,omitempty"`
	LastErrorAt   *time.Time `json:"last_error_at"`
	Retries       int        `json:"consecutive_failures"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	Backlog       bool       `json:"backlog"`
	LastBatchMS   int64      `json:"last_batch_ms"`
	Received      int64      `json:"received"`
	Accepted      int64      `json:"accepted"`
	Ignored       int64      `json:"ignored"`
	Deduplicated  int64      `json:"deduplicated"`
	Malformed     int64      `json:"malformed"`
	Suppressed    int64      `json:"suppressed"`
	Failed        int64      `json:"failed"`
}

// Misconfigured is the state of a source enabled in the settings whose token isn't set.
const Misconfigured = "misconfigured"

// Registry is shared by the workers and the API.
type Registry struct {
	mu      sync.Mutex
	started time.Time
	leader  bool
	note    string
	sources map[string]*Source
	api     apiStats
}

type apiStats struct {
	requests  int64
	errors    int64
	throttled int64
	durations []float64 // the last 2,000, in milliseconds
	next      int
}

// New starts a registry at now.
func New(now time.Time) *Registry {
	return &Registry{started: now.UTC(), sources: map[string]*Source{}}
}

// Started is when the counters began.
func (r *Registry) Started() time.Time { return r.started }

// Update changes one source's state under the lock.
func (r *Registry) Update(name string, f func(*Source)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sources[name]
	if !ok {
		s = &Source{Name: name, State: "starting"}
		r.sources[name] = s
	}
	f(s)
}

// Sources copies every source's state, by name.
func (r *Registry) Sources() []Source {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Source, 0, len(r.sources))
	for _, s := range r.sources {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetLeader records whether this process holds the ingestion lease, and why not.
func (r *Registry) SetLeader(leader bool, note string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.leader, r.note = leader, note
}

// Leader reports the lease state.
func (r *Registry) Leader() (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.leader, r.note
}

// ObserveRequest records one API answer.
func (r *Registry) ObserveRequest(d time.Duration, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.api.requests++
	if status >= 500 {
		r.api.errors++
	}
	if status == 429 {
		r.api.throttled++
	}
	ms := float64(d.Microseconds()) / 1000
	if len(r.api.durations) < 2000 {
		r.api.durations = append(r.api.durations, ms)
	} else {
		r.api.durations[r.api.next] = ms
		r.api.next = (r.api.next + 1) % 2000
	}
}

// APIStats is the API's runtime summary.
type APIStats struct {
	Requests  int64    `json:"requests"`
	Errors    int64    `json:"errors_5xx"`
	Throttled int64    `json:"throttled_429"`
	P50MS     *float64 `json:"p50_ms"`
	P95MS     *float64 `json:"p95_ms"`
	Window    int      `json:"sampled_requests"`
}

// API summarizes the API's answers since start, with percentiles over the last 2,000.
func (r *Registry) API() APIStats {
	r.mu.Lock()
	d := slices.Clone(r.api.durations)
	s := APIStats{Requests: r.api.requests, Errors: r.api.errors, Throttled: r.api.throttled, Window: len(d)}
	r.mu.Unlock()
	if len(d) > 0 {
		sort.Float64s(d)
		p50, p95 := d[len(d)*50/100], d[min(len(d)-1, len(d)*95/100)]
		s.P50MS, s.P95MS = &p50, &p95
	}
	return s
}
