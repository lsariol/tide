package domain

import "time"

// SessionEvent is a meaningful event as the session rules see it.
type SessionEvent struct {
	ID      string
	Seq     int64 // the tie-breaker for equal times
	Time    time.Time
	Host    string
	Path    string
	RefHost string // the observed referrer's host, if any
	RefPath string
}

// SessionRules are the inactivity thresholds; both are inclusive.
type SessionRules struct {
	Inactivity time.Duration // up to this gap the session always continues
	Extension  time.Duration // up to this gap it continues only with evidence
}

// Continuation says why a next event stays in the session, or that it starts a new one.
type Continuation string

const (
	ContinueInactivity Continuation = "within_inactivity"
	ContinueSamePage   Continuation = "same_page"
	ContinueReferrer   Continuation = "referrer"
	NewSession         Continuation = ""
)

// Continues decides whether next belongs to prev's session. page is the latest event before next
// that has a path (prev itself, usually), since an application event between two page views has none.
// Callers keep one visitor's events, which live in one 90-day window, so a window boundary always splits.
func (r SessionRules) Continues(prev, page, next SessionEvent) Continuation {
	if EpochOf(prev.Time) != EpochOf(next.Time) {
		return NewSession
	}
	gap := next.Time.Sub(prev.Time)
	switch {
	case gap <= r.Inactivity:
		return ContinueInactivity
	case gap > r.Extension:
		return NewSession
	case next.Path != "" && next.Host == page.Host && next.Path == page.Path:
		return ContinueSamePage
	case next.RefHost != "" && next.RefHost == page.Host && (next.RefPath == "" || next.RefPath == page.Path):
		return ContinueReferrer
	}
	return NewSession
}

// Split groups ordered events into sessions. events[0] must start a session: callers
// recompute from a session's first event, whose boundary with the event before it can't change.
func (r SessionRules) Split(events []SessionEvent) [][]SessionEvent {
	var groups [][]SessionEvent
	var page SessionEvent
	for i, e := range events {
		if i > 0 && r.Continues(events[i-1], page, e) != NewSession {
			groups[len(groups)-1] = append(groups[len(groups)-1], e)
		} else {
			groups = append(groups, []SessionEvent{e})
			page = SessionEvent{}
		}
		if e.Path != "" {
			page = e
		}
	}
	return groups
}

// Less orders events by original time, then by the deterministic sequence.
func Less(a, b SessionEvent) bool {
	if !a.Time.Equal(b.Time) {
		return a.Time.Before(b.Time)
	}
	return a.Seq < b.Seq
}
