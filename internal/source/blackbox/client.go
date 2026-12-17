// Package blackbox reads Blackbox's log feed (v1) and gaps with Tide's feed:read and status:read token.
package blackbox

import (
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

// maxBody bounds an answer; a feed page stops at 4 MiB of records.
const maxBody = 16 << 20

// Record is one stored log line as the feed returns it. Message and Attrs are untrusted.
type Record struct {
	ID           int64           `json:"id"`
	TS           time.Time       `json:"ts"`
	Project      *string         `json:"project"`
	Service      string          `json:"service"`
	Container    string          `json:"container"`
	Image        string          `json:"image"`
	Version      *string         `json:"version"`
	Stream       string          `json:"stream"`
	Level        string          `json:"level"`
	Message      string          `json:"message"`
	Attrs        json.RawMessage `json:"attrs"`
	Truncated    bool            `json:"truncated"`
	Redacted     bool            `json:"redacted"`
	AttrsDropped bool            `json:"attrs_dropped"`
}

// Coverage describes the records between the cursor sent and next_cursor.
type Coverage struct {
	State                string     `json:"state"`
	Epoch                string     `json:"epoch"`
	RetentionGapPossible bool       `json:"retention_gap_possible"`
	OldestAvailable      *time.Time `json:"oldest_available_ts"`
}

// Page is one feed answer. Malformed counts records that couldn't be decoded and were skipped.
type Page struct {
	Records    []Record
	Malformed  int
	NextCursor string
	HasMore    bool
	Coverage   Coverage
}

// Gap is a stretch Blackbox knows or suspects it lost.
type Gap struct {
	Kind      string    `json:"kind"`
	Container *string   `json:"container"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Detail    string    `json:"detail"`
	NotedAt   time.Time `json:"noted_at"`
}

// Error is an answer other than 200: Code is Blackbox's code when it sent one.
type Error struct {
	Status     int
	Code       string
	Message    string
	Epoch      string
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Blackbox: %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("Blackbox: answered %d: %s", e.Status, e.Message)
}

// Feed error codes Tide acts on.
const (
	CodeEpochMismatch  = "epoch_mismatch"
	CodeCursorAhead    = "cursor_ahead"
	CodeRestorePending = "restore_pending"
	CodeInvalidCursor  = "invalid_cursor"
)

// IsCode reports a Blackbox error with that code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client calls blackbox-api.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// New returns a client with bounded timeouts.
func New(base, token string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// Feed reads one page after cursor; an empty cursor starts at the oldest line Blackbox has.
func (c *Client) Feed(ctx context.Context, cursor string, limit int) (Page, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var raw struct {
		Records    []json.RawMessage `json:"records"`
		NextCursor *string           `json:"next_cursor"`
		HasMore    *bool             `json:"has_more"`
		Coverage   *Coverage         `json:"coverage"`
	}
	if err := c.get(ctx, "/v1/log-feed", q, &raw); err != nil {
		return Page{}, err
	}
	if raw.NextCursor == nil || *raw.NextCursor == "" || raw.HasMore == nil || raw.Coverage == nil || raw.Coverage.Epoch == "" {
		return Page{}, fmt.Errorf("Blackbox: the feed's answer lacks next_cursor, has_more or coverage: check that blackbox-api is v0.0.3 or later")
	}
	p := Page{NextCursor: *raw.NextCursor, HasMore: *raw.HasMore, Coverage: *raw.Coverage}
	for _, r := range raw.Records {
		var rec Record
		if err := json.Unmarshal(r, &rec); err != nil || rec.ID <= 0 || rec.TS.IsZero() {
			p.Malformed++
			continue
		}
		rec.TS = rec.TS.UTC()
		p.Records = append(p.Records, rec)
	}
	return p, nil
}

// Gaps lists known and possible loss noted between from and to.
func (c *Client) Gaps(ctx context.Context, from, to time.Time) ([]Gap, error) {
	q := url.Values{"from": {from.UTC().Format(time.RFC3339Nano)}, "to": {to.UTC().Format(time.RFC3339Nano)}}
	var out struct {
		Gaps []Gap `json:"gaps"`
	}
	if err := c.get(ctx, "/v1/gaps", q, &out); err != nil {
		return nil, err
	}
	return out.Gaps, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("Blackbox: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("Blackbox: can't reach %s: %w", c.Base, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("Blackbox: reading the answer: %w", err)
	}
	if len(body) > maxBody {
		return fmt.Errorf("Blackbox: the answer is over %d bytes", maxBody)
	}
	if resp.StatusCode != http.StatusOK {
		e := &Error{Status: resp.StatusCode}
		var eb struct {
			Error string `json:"error"`
			Code  string `json:"code"`
			Epoch string `json:"epoch"`
		}
		if json.Unmarshal(body, &eb) == nil {
			e.Code, e.Message, e.Epoch = eb.Code, eb.Error, eb.Epoch
		}
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			e.Message += ": check SHARED_BLACKBOX_TIDE_TOKEN matches Blackbox's tide consumer"
		case http.StatusForbidden:
			e.Message += ": the tide consumer needs feed:read and status:read (Blackbox v0.0.4 or later)"
		}
		if s := resp.Header.Get("Retry-After"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n >= 0 {
				e.RetryAfter = time.Duration(n) * time.Second
			}
		}
		return e
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("Blackbox: the answer isn't the expected JSON: %w", err)
	}
	return nil
}
