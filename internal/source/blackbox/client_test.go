package blackbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	Body   json.RawMessage `json:"body"`
	Status int             `json:"status"`
}

func load(t *testing.T, name string) fixture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "feed", "v1", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// serve answers every request with one fixture, recording what was asked.
func serve(t *testing.T, f fixture, header http.Header) (*Client, *http.Request) {
	t.Helper()
	var got http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = *r
		for k, v := range header {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.Status)
		_, _ = w.Write(f.Body)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL+"/", strings.Repeat("t", 40)), &got
}

func TestFeedPages(t *testing.T) {
	c, req := serve(t, load(t, "first-page"), nil)
	p, err := c.Feed(context.Background(), "", 500)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Path != "/v1/log-feed" || req.URL.Query().Get("limit") != "500" || req.URL.Query().Has("cursor") {
		t.Fatalf("request %s", req.URL)
	}
	if req.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 40) {
		t.Fatal("no bearer token")
	}
	if len(p.Records) == 0 || !p.HasMore || p.NextCursor == "" || p.Coverage.Epoch == "" || p.Malformed != 0 {
		t.Fatalf("page %+v", p)
	}
	if p.Records[0].ID != 41 || p.Records[0].TS.Location() != time.UTC || *p.Records[0].Project != "web" {
		t.Fatalf("record %+v", p.Records[0])
	}

	c, req = serve(t, load(t, "next-page"), nil)
	p, err = c.Feed(context.Background(), "ZjE6abc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Query().Get("cursor") != "ZjE6abc" || req.URL.Query().Has("limit") {
		t.Fatalf("request %s", req.URL)
	}
	if !p.Records[0].AttrsDropped || !p.Records[0].Redacted || string(p.Records[0].Attrs) != "null" {
		t.Fatalf("flags %+v", p.Records[0])
	}

	c, _ = serve(t, load(t, "empty-poll"), nil)
	p, err = c.Feed(context.Background(), "x", 10)
	if err != nil || len(p.Records) != 0 || p.HasMore || p.Coverage.OldestAvailable == nil {
		t.Fatalf("empty poll %+v %v", p, err)
	}
}

func TestFeedErrors(t *testing.T) {
	cases := []struct {
		fixture string
		header  http.Header
		code    string
		status  int
		retry   time.Duration
		epoch   bool
	}{
		{"error-epoch-mismatch", nil, CodeEpochMismatch, 409, 0, true},
		{"error-cursor-ahead", nil, CodeCursorAhead, 409, 0, true},
		{"error-restore-pending", http.Header{"Retry-After": {"60"}}, CodeRestorePending, 503, time.Minute, false},
		{"error-invalid-cursor", nil, CodeInvalidCursor, 400, 0, false},
		{"error-invalid-limit", nil, "invalid_request", 400, 0, false},
	}
	for _, tc := range cases {
		c, _ := serve(t, load(t, tc.fixture), tc.header)
		_, err := c.Feed(context.Background(), "x", 1)
		if !IsCode(err, tc.code) {
			t.Errorf("%s: got %v", tc.fixture, err)
			continue
		}
		e := err.(*Error)
		if e.Status != tc.status || e.RetryAfter != tc.retry || (e.Epoch != "") != tc.epoch || e.Message == "" {
			t.Errorf("%s: %+v", tc.fixture, e)
		}
	}
}

func TestFeedMalformed(t *testing.T) {
	body := `{"records":[{"id":1,"ts":"2026-12-01T09:30:00Z","service":"s","container":"c","stream":"stdout","level":"info","message":"ok","attrs":{}},
	{"id":"two"},{"id":0,"ts":"2026-12-01T09:30:00Z"},{"id":3}],
	"next_cursor":"c","has_more":false,"coverage":{"state":"complete_within_retention","epoch":"e"}}`
	c, _ := serve(t, fixture{Body: json.RawMessage(body), Status: 200}, nil)
	p, err := c.Feed(context.Background(), "", 0)
	if err != nil || len(p.Records) != 1 || p.Malformed != 3 {
		t.Fatalf("got %d records, %d malformed, %v", len(p.Records), p.Malformed, err)
	}
	c, _ = serve(t, fixture{Body: json.RawMessage(`{"records":[]}`), Status: 200}, nil)
	if _, err := c.Feed(context.Background(), "", 0); err == nil {
		t.Fatal("answer without a cursor accepted")
	}
	c, _ = serve(t, fixture{Body: json.RawMessage(`"not json`), Status: 200}, nil)
	if _, err := c.Feed(context.Background(), "", 0); err == nil {
		t.Fatal("broken JSON accepted")
	}
}

func TestAuthHints(t *testing.T) {
	for status, hint := range map[int]string{401: "SHARED_BLACKBOX_TIDE_TOKEN", 403: "feed:read"} {
		c, _ := serve(t, fixture{Body: json.RawMessage(`{"error":"no"}`), Status: status}, nil)
		_, err := c.Feed(context.Background(), "", 0)
		if err == nil || !strings.Contains(err.Error(), hint) || strings.Contains(err.Error(), strings.Repeat("t", 40)) {
			t.Errorf("%d: %v", status, err)
		}
	}
	c, _ := serve(t, fixture{Body: json.RawMessage(`<html>bad gateway</html>`), Status: 502}, nil)
	if _, err := c.Feed(context.Background(), "", 0); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("502: %v", err)
	}
}

func TestGaps(t *testing.T) {
	body := `{"gaps":[{"kind":"dropped","container":"web-site","from":"2026-12-01T09:00:00Z","to":"2026-12-01T09:05:00Z","detail":"buffer full","noted_at":"2026-12-01T09:05:01Z"},
	{"kind":"possible_loss","container":null,"from":"2026-12-01T10:00:00Z","to":"2026-12-01T10:01:00Z","detail":"restart","noted_at":"2026-12-01T10:01:00Z"}]}`
	c, req := serve(t, fixture{Body: json.RawMessage(body), Status: 200}, nil)
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	gaps, err := c.Gaps(context.Background(), from, from.Add(24*time.Hour))
	if err != nil || len(gaps) != 2 || gaps[1].Container != nil || *gaps[0].Container != "web-site" {
		t.Fatalf("gaps %+v %v", gaps, err)
	}
	if req.URL.Path != "/v1/gaps" || req.URL.Query().Get("from") != "2026-12-01T00:00:00Z" {
		t.Fatalf("request %s", req.URL)
	}
}
