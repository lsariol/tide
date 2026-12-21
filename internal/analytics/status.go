package analytics

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/health"
)

// Status is the service's health for operators and Sonar.
type Status struct {
	Version   string           `json:"version"`
	StartedAt time.Time        `json:"started_at"`
	Ingesting bool             `json:"ingesting"`
	LeaseNote string           `json:"lease_note,omitempty"`
	Sources   []SourceStatus   `json:"sources"`
	Gaps24h   int64            `json:"gaps_noted_24h"`
	Storage   StorageBrief     `json:"storage"`
	API       health.APIStats  `json:"api"`
	Attention []string         `json:"attention"`
	Counters  CounterSemantics `json:"counter_semantics"`
}

// CounterSemantics says when each kind of counter starts.
type CounterSemantics struct {
	Durable string `json:"durable"`
	Runtime string `json:"runtime"`
}

// StorageBrief is the size and warning level.
type StorageBrief struct {
	DatabaseBytes int64  `json:"database_bytes"`
	Level         string `json:"warning_level" enum:"none|warning|urgent"`
}

// SourceStatus is one source partition: durable progress and this process's runtime state.
type SourceStatus struct {
	Source              string          `json:"source"`
	Partition           string          `json:"partition"`
	Capability          string          `json:"capability" enum:"full_within_scope|observed|sampled|estimated|backfill|reference|disabled"`
	State               string          `json:"state" enum:"ok|behind|degraded|stale|unknown|disabled"`
	Note                string          `json:"note,omitempty"`
	Label               string          `json:"label,omitempty"` // what a person knows the partition by, such as a zone's hosts
	Epoch               *string         `json:"epoch"`
	Coverage            string          `json:"coverage"`
	WindowEnd           *time.Time      `json:"window_end"`
	PositionAt          *time.Time      `json:"position_at"`
	CaughtUpAt          *time.Time      `json:"caught_up_at"`
	DelaySeconds        *float64        `json:"delay_seconds"`
	Backfill            *Backfill       `json:"backfill"`
	LastSuccessAt       *time.Time      `json:"last_success_at"`
	LastAttemptAt       *time.Time      `json:"last_attempt_at"`
	LastErrorAt         *time.Time      `json:"last_error_at"`
	LastError           string          `json:"last_error"`
	ConsecutiveFailures int             `json:"consecutive_failures"`
	LastBatchMS         *int            `json:"last_batch_ms"`
	NewestEventAt       *time.Time      `json:"newest_event_at"`
	QuietSeconds        *float64        `json:"seconds_since_newest_event"`
	Durable             DurableCounters `json:"durable"`
	Runtime             *health.Source  `json:"runtime"`
}

// Backfill is a one-time pass over a source's history: reading from From up to To, now at Position.
type Backfill struct {
	State    string     `json:"state" enum:"running|complete"`
	From     *time.Time `json:"from"`
	To       *time.Time `json:"to"`
	Position *time.Time `json:"position"`
	Progress *float64   `json:"progress"`
	DoneAt   *time.Time `json:"completed_at"`
}

// DurableCounters survive restarts; they count from Since.
type DurableCounters struct {
	Since        time.Time `json:"since"`
	Received     int64     `json:"received"`
	Accepted     int64     `json:"accepted"`
	Ignored      int64     `json:"ignored"`
	Deduplicated int64     `json:"deduplicated"`
	Malformed    int64     `json:"malformed"`
	Suppressed   int64     `json:"suppressed"`
	AttrsLost    int64     `json:"attrs_lost"`
	Batches      int64     `json:"batches"`
	Failures     int64     `json:"failures"`
}

// Sources reads every source partition's state, joined with this process's runtime view.
func (e *Engine) SourceStates(ctx context.Context, reg *health.Registry) ([]SourceStatus, error) {
	rows, err := e.DB.Query(ctx, `SELECT source, partition, epoch, coverage, window_end, last_success_at, last_attempt_at, last_error_at,
		last_error, consecutive_failures, last_batch_ms, newest_event_at, counters_since, received, accepted, ignored, deduplicated,
		malformed, suppressed, attrs_lost, batches, failures, position_at, caught_up_at, backfill_from, backfill_to, backfill_done_at
		FROM tide.source_state ORDER BY source, partition`)
	if err != nil {
		return nil, fmt.Errorf("database: reading source state: %w", err)
	}
	defer rows.Close()
	stored := map[string]SourceStatus{}
	for rows.Next() {
		var s SourceStatus
		var bf Backfill
		d := &s.Durable
		if err := rows.Scan(&s.Source, &s.Partition, &s.Epoch, &s.Coverage, &s.WindowEnd, &s.LastSuccessAt, &s.LastAttemptAt, &s.LastErrorAt,
			&s.LastError, &s.ConsecutiveFailures, &s.LastBatchMS, &s.NewestEventAt, &d.Since, &d.Received, &d.Accepted, &d.Ignored,
			&d.Deduplicated, &d.Malformed, &d.Suppressed, &d.AttrsLost, &d.Batches, &d.Failures,
			&s.PositionAt, &s.CaughtUpAt, &bf.From, &bf.To, &bf.DoneAt); err != nil {
			return nil, err
		}
		s.PositionAt, s.CaughtUpAt = utc(s.PositionAt), utc(s.CaughtUpAt)
		if bf.To != nil {
			bf.From, bf.To, bf.DoneAt, bf.Position = utc(bf.From), utc(bf.To), utc(bf.DoneAt), s.PositionAt
			bf.State = "running"
			if bf.DoneAt != nil {
				bf.State = "complete"
				one := 1.0
				bf.Progress = &one
			} else if bf.From != nil && bf.Position != nil && bf.To.After(*bf.From) {
				p := min(max(bf.Position.Sub(*bf.From).Seconds()/bf.To.Sub(*bf.From).Seconds(), 0), 1)
				bf.Progress = &p
			}
			s.Backfill = &bf
		}
		s.WindowEnd, s.LastSuccessAt, s.LastAttemptAt, s.LastErrorAt, s.NewestEventAt = utc(s.WindowEnd), utc(s.LastSuccessAt), utc(s.LastAttemptAt), utc(s.LastErrorAt), utc(s.NewestEventAt)
		d.Since = d.Since.UTC()
		stored[s.Source+"/"+s.Partition] = s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	runtime := map[string]health.Source{}
	if reg != nil {
		for _, r := range reg.Sources() {
			runtime[r.Name] = r
		}
	}
	now := e.Now()
	cov, err := e.Coverage(ctx, Scope{From: now.Add(-time.Hour), To: now})
	if err != nil {
		return nil, err
	}
	states := map[string]string{}
	for _, c := range cov.Sources {
		states[c.Source+"/"+c.Partition] = c.State
	}
	var out []SourceStatus
	for _, si := range e.Sources {
		s, ok := stored[si.Source+"/"+si.Partition]
		if !ok {
			s = SourceStatus{Source: si.Source, Partition: si.Partition, Coverage: "unknown"}
		}
		s.Capability, s.Note, s.Label = si.Capability, si.Note, si.Label
		s.State = states[si.Source+"/"+si.Partition]
		if si.Auxiliary {
			s.State = auxiliaryState(s, si, now)
		}
		if s.Capability != "disabled" {
			s.DelaySeconds = delay(s, si, now)
			if s.NewestEventAt != nil {
				q := max(now.Sub(*s.NewestEventAt).Seconds(), 0)
				s.QuietSeconds = &q
			}
		}
		name := si.Source
		switch {
		case si.Partition == "gaps":
			name = si.Source + "_gaps"
		case si.Partition == "history":
			name = si.Source + "_history"
		case si.Source == "verification", si.Source == "sonar":
			name = si.Source
		case si.Source != "blackbox" && si.Partition != "account":
			name = si.Source + ":" + si.Partition
		}
		if r, ok := runtime[name]; ok {
			r := r
			s.Runtime = &r
			if r.Note != "" {
				s.Note = joinNote(s.Note, r.Note)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func timeOrNever(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

// Status combines sources, gaps, storage and the API's own numbers.
func (e *Engine) Status(ctx context.Context, reg *health.Registry, version string, storage config.Storage) (Status, error) {
	st := Status{Version: version, StartedAt: reg.Started(), API: reg.API(), Attention: []string{},
		Counters: CounterSemantics{Durable: "since each source's first read; they survive restarts", Runtime: "since started_at; reset on restart"}}
	st.Ingesting, st.LeaseNote = reg.Leader()
	var err error
	if st.Sources, err = e.SourceStates(ctx, reg); err != nil {
		return st, err
	}
	if err := e.DB.QueryRow(ctx, `SELECT count(*) FROM tide.gaps WHERE noted_at >= $1`, e.Now().Add(-24*time.Hour)).Scan(&st.Gaps24h); err != nil {
		return st, fmt.Errorf("database: counting gaps: %w", err)
	}
	if err := e.DB.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&st.Storage.DatabaseBytes); err != nil {
		return st, fmt.Errorf("database: measuring the database: %w", err)
	}
	st.Storage.Level = level(storage, st.Storage.DatabaseBytes)
	for _, s := range st.Sources {
		msg := ""
		switch {
		case s.State == "stale" || s.State == "degraded":
			msg = fmt.Sprintf("%s/%s is %s", s.Source, s.Partition, s.State)
		case s.State == "behind" && (s.Backfill == nil || s.Backfill.State != "running"):
			// A source reading its history is expected to be behind; one that fell behind isn't.
			msg = fmt.Sprintf("%s/%s is behind: last caught up %s", s.Source, s.Partition, timeOrNever(s.CaughtUpAt))
		case s.State == "unknown" && s.ConsecutiveFailures > 0:
			// Failing since its first attempt, such as a wrong token: it has never answered.
			msg = fmt.Sprintf("%s/%s has never answered", s.Source, s.Partition)
		default:
			continue
		}
		if s.LastError != "" {
			msg += ": " + s.LastError
		}
		st.Attention = append(st.Attention, msg)
	}
	for _, r := range reg.Sources() {
		if r.State == health.Misconfigured {
			st.Attention = append(st.Attention, r.Name+" is off: "+r.DisabledReason)
		}
		for _, w := range r.Warnings {
			st.Attention = append(st.Attention, r.Name+": "+w)
		}
	}
	if st.Storage.Level != "none" {
		st.Attention = append(st.Attention, fmt.Sprintf("the database is %.2f GB, at its %s threshold", float64(st.Storage.DatabaseBytes)/1e9, st.Storage.Level))
	}
	if !st.Ingesting && st.LeaseNote != "" {
		st.Attention = append(st.Attention, "not ingesting: "+st.LeaseNote)
	}
	return st, nil
}

// delay is how late a source is against what's expected of it: for a feed or window, the time
// since it last caught up; for an address list, how long its refresh is overdue (0 on schedule);
// for a finished history pass, nothing (null), since it has nothing left to read.
func delay(s SourceStatus, si SourceInfo, now time.Time) *float64 {
	var d float64
	switch {
	case si.Capability == CapabilityReference:
		if s.LastSuccessAt == nil {
			return nil
		}
		d = now.Sub(*s.LastSuccessAt).Seconds() - si.PollInterval.Seconds()
	case si.Capability == CapabilityBackfill && s.Backfill != nil && s.Backfill.State == "complete":
		return nil
	case s.CaughtUpAt != nil:
		d = now.Sub(*s.CaughtUpAt).Seconds()
	default:
		return nil
	}
	d = max(d, 0)
	return &d
}

// auxiliaryState is a history pass's or an address list's state: it never decides coverage.
func auxiliaryState(s SourceStatus, si SourceInfo, now time.Time) string {
	switch {
	case si.Capability == "disabled":
		return "disabled"
	case s.LastSuccessAt == nil && s.ConsecutiveFailures == 0:
		return "unknown"
	case s.ConsecutiveFailures > 0:
		return "degraded"
	case si.Capability == CapabilityReference && now.Sub(*s.LastSuccessAt) > 3*si.PollInterval:
		return "stale"
	case s.Backfill != nil && s.Backfill.State == "running":
		return "behind"
	}
	return "ok"
}

func level(cfg config.Storage, bytes int64) string {
	switch {
	case float64(bytes) >= cfg.UrgentGB*1e9:
		return "urgent"
	case float64(bytes) >= cfg.WarnGB*1e9:
		return "warning"
	}
	return "none"
}

// Storage is the database's size, growth and what it holds.
type Storage struct {
	DatabaseBytes     int64            `json:"database_bytes"`
	SampledAt         *time.Time       `json:"categories_sampled_at"`
	Categories        map[string]int64 `json:"category_bytes"`
	EstimatedRows     map[string]int64 `json:"estimated_rows"`
	WarnGB            float64          `json:"warn_gb"`
	UrgentGB          float64          `json:"urgent_gb"`
	Level             string           `json:"warning_level" enum:"none|warning|urgent"`
	LastWarnedAt      *time.Time       `json:"last_warned_at"`
	GrowthPerDay      *float64         `json:"growth_bytes_per_day"`
	GrowthBasis       string           `json:"growth_basis" enum:"samples|stored_data|none"`
	GrowthPerMonth    *float64         `json:"growth_bytes_per_30_days"`
	DaysToWarn        *float64         `json:"projected_days_to_warn"`
	DaysToUrgent      *float64         `json:"projected_days_to_urgent"`
	OldestEvent       *time.Time       `json:"oldest_event"`
	OldestObservation *time.Time       `json:"oldest_observation"`
	Samples           []StorageSample  `json:"daily_samples"`
	Notes             []string         `json:"notes"`
}

// StorageSample is the size at the last sample of a day.
type StorageSample struct {
	Day   time.Time `json:"day"`
	Bytes int64     `json:"database_bytes"`
}

// growthWeek is how much history a growth rate needs: shorter, the rate is a start-up's, not a trend.
const growthWeek = 7 * 24 * time.Hour

// Storage reports size, growth and projections. Growth comes from the daily size samples once they
// span a week; before that, from the share of stored rows the last week added, since the first days'
// samples hold a whole backfill and the space a rebuild frees and reuses.
func (e *Engine) Storage(ctx context.Context, cfg config.Storage) (Storage, error) {
	s := Storage{WarnGB: cfg.WarnGB, UrgentGB: cfg.UrgentGB, Categories: map[string]int64{}, EstimatedRows: map[string]int64{},
		Samples: []StorageSample{}, Notes: []string{"sizes include indexes; nothing is deleted automatically when a threshold is passed"}}
	if err := e.DB.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&s.DatabaseBytes); err != nil {
		return s, fmt.Errorf("database: measuring the database: %w", err)
	}
	s.Level = level(cfg, s.DatabaseBytes)
	var cats, counts []byte
	err := e.DB.QueryRow(ctx, `SELECT sampled_at, categories, counts FROM tide.storage_samples ORDER BY sampled_at DESC LIMIT 1`).Scan(&s.SampledAt, &cats, &counts)
	if err == nil {
		_ = json.Unmarshal(cats, &s.Categories)
		_ = json.Unmarshal(counts, &s.EstimatedRows)
		s.SampledAt = utc(s.SampledAt)
	}
	_ = e.DB.QueryRow(ctx, `SELECT last_warned_at FROM tide.warning_state WHERE kind = 'database_size'`).Scan(&s.LastWarnedAt)
	s.LastWarnedAt = utc(s.LastWarnedAt)
	if err := e.DB.QueryRow(ctx, `SELECT (SELECT min(occurred_at) FROM tide.events), (SELECT min(observed_at) FROM tide.observations)`).
		Scan(&s.OldestEvent, &s.OldestObservation); err != nil {
		return s, fmt.Errorf("database: finding the oldest data: %w", err)
	}
	s.OldestEvent, s.OldestObservation = utc(s.OldestEvent), utc(s.OldestObservation)
	rows, err := e.DB.Query(ctx, `SELECT DISTINCT ON (date_trunc('day', sampled_at)) date_trunc('day', sampled_at), database_bytes
		FROM tide.storage_samples WHERE sampled_at >= $1 ORDER BY date_trunc('day', sampled_at), sampled_at DESC`, e.Now().Add(-90*24*time.Hour))
	if err != nil {
		return s, fmt.Errorf("database: reading storage samples: %w", err)
	}
	for rows.Next() {
		var x StorageSample
		if err := rows.Scan(&x.Day, &x.Bytes); err != nil {
			rows.Close()
			return s, err
		}
		x.Day = x.Day.UTC()
		s.Samples = append(s.Samples, x)
	}
	rows.Close()
	s.GrowthBasis = "none"
	if n := len(s.Samples); n >= 2 {
		first, last := s.Samples[max(0, n-31)], s.Samples[n-1]
		if span := last.Day.Sub(first.Day); span >= growthWeek {
			g := float64(last.Bytes-first.Bytes) / (span.Hours() / 24)
			s.GrowthPerDay, s.GrowthBasis = &g, "samples"
		}
	}
	if s.GrowthPerDay == nil {
		g, ok, err := e.storedGrowth(ctx)
		if err != nil {
			return s, err
		}
		if ok {
			share := g * float64(s.DatabaseBytes)
			s.GrowthPerDay, s.GrowthBasis = &share, "stored_data"
			s.Notes = append(s.Notes, "growth is estimated from the rows the last 7 days added, until size samples span a week")
		}
	}
	if g := s.GrowthPerDay; g != nil {
		m := *g * 30
		s.GrowthPerMonth = &m
		if *g > 0 {
			for _, t := range []struct {
				gb  float64
				dst **float64
			}{{cfg.WarnGB, &s.DaysToWarn}, {cfg.UrgentGB, &s.DaysToUrgent}} {
				if left := t.gb*1e9 - float64(s.DatabaseBytes); left > 0 {
					d := left / *g
					*t.dst = &d
				}
			}
		}
	} else {
		s.Notes = append(s.Notes, "growth and projections need a week of stored data")
	}
	return s, nil
}

// storedGrowth is the share of stored rows (observations and edge rows) the last 7 days of data added,
// per day; false while the data spans less than a week. Rows count by when their traffic happened, so a
// backfill adds to the days it covers.
func (e *Engine) storedGrowth(ctx context.Context) (float64, bool, error) {
	now := e.Now()
	var total, recent int64
	var oldest *time.Time
	err := e.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM tide.observations) + (SELECT count(*) FROM tide.edge_traffic),
		(SELECT count(*) FROM tide.observations WHERE observed_at >= $1 AND observed_at < $2)
		  + (SELECT count(*) FROM tide.edge_traffic WHERE hour >= $1 AND hour < $2),
		LEAST((SELECT min(observed_at) FROM tide.observations), (SELECT min(hour) FROM tide.edge_traffic))`,
		now.Add(-growthWeek), now).Scan(&total, &recent, &oldest)
	if err != nil {
		return 0, false, fmt.Errorf("database: measuring recent growth: %w", err)
	}
	if total == 0 || oldest == nil || now.Sub(*oldest) < growthWeek {
		return 0, false, nil
	}
	return float64(recent) / float64(total) / 7, true, nil
}
