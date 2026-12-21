package sonar

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// answerJSON has the shape of Sonar's /v1/monitor/projects: fields Tide doesn't read are ignored.
const answerJSON = `{
  "generated_at": "2026-03-02T15:00:00Z",
  "fresh": true,
  "projects": [
    {"project": "example-web", "group": null, "state": "operational", "services": [
      {"service": "site", "state": "operational", "counted": true, "public_url": "https://www.example.com",
       "host_aliases": ["example.com"], "analytics": "audience", "update": null, "usage": {}, "containers": []},
      {"service": "worker", "state": "operational", "counted": true, "public_url": null,
       "host_aliases": [], "analytics": null, "update": null, "usage": {}, "containers": []}
    ], "checks": []},
    {"project": "cloudflared", "group": "infrastructure", "services": [], "checks": []}
  ]
}`

func serve(t *testing.T, code int, body string) *Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/monitor/projects" || r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return New(s.URL+"/", "token")
}

func TestProjects(t *testing.T) {
	a, err := serve(t, http.StatusOK, answerJSON).Projects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Projects) != 2 || len(a.Projects[0].Services) != 2 {
		t.Fatalf("answer: %+v", a)
	}
	site, worker := a.Projects[0].Services[0], a.Projects[0].Services[1]
	if *site.PublicURL != "https://www.example.com" || len(*site.HostAliases) != 1 || *site.Analytics != "audience" {
		t.Errorf("site: %+v", site)
	}
	if worker.PublicURL != nil || worker.HostAliases == nil || len(*worker.HostAliases) != 0 || worker.Analytics != nil {
		t.Errorf("worker: %+v", worker)
	}
}

func TestProjectsRefusals(t *testing.T) {
	old := strings.ReplaceAll(strings.ReplaceAll(answerJSON, `"host_aliases": ["example.com"], `, ""), `"host_aliases": [], `, "")
	for name, c := range map[string]struct {
		code       int
		body, want string
	}{
		"token":    {http.StatusUnauthorized, "", "refused Tide's token (401): SHARED_SONAR_TIDE_TOKEN"},
		"scope":    {http.StatusForbidden, "", "lacks monitor:read (403)"},
		"old api":  {http.StatusNotFound, "", "needs Sonar v0.4.0 or later"},
		"starting": {http.StatusServiceUnavailable, "", "unavailable (503)"},
		"other":    {http.StatusTeapot, "", "answered 418"},
		"stale":    {http.StatusOK, strings.Replace(answerJSON, `"fresh": true`, `"fresh": false`, 1), "stale (fresh: false, generated 2026-03-02T15:00:00Z)"},
		"never":    {http.StatusOK, `{"generated_at": null, "fresh": false, "projects": []}`, "generated none"},
		"labels":   {http.StatusOK, old, "no service labels (host_aliases): Tide needs Sonar v0.4.0"},
		"json":     {http.StatusOK, `<html>`, "isn't the projects JSON"},
	} {
		_, err := serve(t, c.code, c.body).Projects(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "Sonar: ") {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "token\"") {
			t.Errorf("%s: the error shows the token: %v", name, err)
		}
	}
	if _, err := New("http://127.0.0.1:1", "token").Projects(context.Background()); err == nil || !strings.Contains(err.Error(), "can't reach") {
		t.Errorf("unreachable: %v", err)
	}
}
