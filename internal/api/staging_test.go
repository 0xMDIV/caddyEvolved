package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/sites"
)

// Acceptance I6: a changed setting is active only on the test address until
// it is taken over.
func TestStaging(t *testing.T) {
	s, tok := presetServer(t)
	call := func(method, path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	file := func(id string) string {
		b, _ := os.ReadFile(filepath.Join(s.Paths.SitesDir, id+".caddy"))
		return string(b)
	}
	live := sites.Site{ID: "a", Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"x:1"}, TLS: sites.TLSAuto, Enabled: true}
	if c, b := call("POST", "/api/sites", live); c != 201 {
		t.Fatal(c, b)
	}
	before := file("a")
	next := live
	next.MaxBodyMB = 7
	next.Tailnet = ""
	try := map[string]any{"site": next, "host": ":8443"}
	if c, b := call("PUT", "/api/sites/a/staging", try); c != 200 {
		t.Fatal(c, b)
	}
	if file("a") != before {
		t.Error("laufende Site geändert")
	}
	if f := file("a-staging"); !strings.Contains(f, "max_size 7MiB") || !strings.HasPrefix(f[strings.Index(f, "\n")+1:], ":8443 {") || !strings.Contains(f, "@cev_staging") || strings.Contains(f, "a.example.com") {
		t.Error(f)
	}
	if c, _ := call("PUT", "/api/sites/a-staging", next); c == 200 {
		t.Error("Testversion direkt geändert")
	}
	if c, _ := call("PUT", "/api/sites/a-staging/staging", try); c == 200 {
		t.Error("Testversion der Testversion")
	}
	for _, h := range []string{"a.example.com", ":443", "", "x y"} {
		if c, _ := call("PUT", "/api/sites/a/staging", map[string]any{"site": next, "host": h}); c == 200 {
			t.Errorf("Adresse %q angenommen", h)
		}
	}

	// Somebody changes the live site meanwhile.
	other := live
	other.NoLog = true
	call("PUT", "/api/sites/a", other)
	if c, b := call("POST", "/api/sites/a/staging/apply", map[string]any{}); c != 409 || !strings.Contains(b, "staging_outdated") {
		t.Error(c, b)
	}
	if c, b := call("POST", "/api/sites/a/staging/apply", map[string]any{"force": true}); c != 200 {
		t.Error(c, b)
	}
	if f := file("a"); !strings.Contains(f, "max_size 7MiB") || !strings.Contains(f, "a.example.com") || strings.Contains(f, "@cev_staging") || file("a-staging") != "" {
		t.Error(f)
	}
	if got, _ := s.Sites.Get("a"); got.Staging != nil || got.UpdatedAt.IsZero() || got.NoLog {
		t.Errorf("%+v", got)
	}

	// Discard, and deleting the site takes the test version along.
	call("PUT", "/api/sites/a/staging", try)
	if c, _ := call("DELETE", "/api/sites/a/staging", nil); c != 200 || file("a-staging") != "" || file("a") == "" {
		t.Error("verwerfen", c)
	}
	if c, _ := call("DELETE", "/api/sites/a/staging", nil); c != 404 {
		t.Error("zweimal verworfen", c)
	}
	call("PUT", "/api/sites/a/staging", try)
	if c, _ := call("DELETE", "/api/sites/a", nil); c != 200 || file("a-staging") != "" || file("a") != "" {
		t.Error("löschen", c)
	}
	if c, _ := call("DELETE", "/api/sites/a", nil); c != 404 {
		t.Error("zweimal gelöscht", c)
	}
}
