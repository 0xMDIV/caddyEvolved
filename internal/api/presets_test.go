package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/cmdx"
	"caddyevolved/internal/config"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sites"
)

func presetServer(t *testing.T) (*Server, string) {
	t.Helper()
	root := t.TempDir()
	paths := config.NewPaths(root)
	store, _ := auth.LoadStore(filepath.Join(root, "auth.json"))
	store.SetPassword("Sehr-Geheim-123!")
	write, _, _ := store.CreateToken(auth.TokenSpec{Name: "schreiber", Scope: auth.ScopeWrite})
	for _, d := range []string{filepath.Dir(paths.CaddyBin), filepath.Dir(paths.Caddyfile), paths.SitesDir, paths.Etc} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(paths.CaddyBin, []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(paths.Caddyfile, []byte("{\n}\n"), 0o644)
	s := New(&Server{Paths: paths, Auth: store, Runner: cmdx.NewFake(), Events: events.Open(filepath.Join(root, "events.jsonl")), Insecure: true, Bind: "127.0.0.1"})
	s.Sites.SetOptions(s.siteOptions()) // as StartBackground does
	return s, write
}

func TestAppProtectionOptions(t *testing.T) {
	st := sites.Site{App: "vaultwarden", RateLimit: &sites.RateLimit{Enabled: true, Events: 900, Window: "1m", Rules: []sites.RateRule{{Paths: []string{"/identity/connect/token"}, Methods: []string{"POST"}, Events: 7, Window: "1m"}}}}
	for range 2 {
		configureAppProtection(&st, presetRequest{Scanner: true, Logins: true})
	}
	if st.Scanner == nil || st.RateLimit.Events != 900 || len(st.RateLimit.Rules) != 2 || st.RateLimit.Rules[0].Events != 7 {
		t.Fatalf("lost override: %+v", st.RateLimit)
	}
	for _, app := range []string{"immich", "plex", "n8n"} {
		st = sites.Site{App: app, Scanner: &sites.ScannerPolicy{Action: "report", Groups: []string{"debug"}}}
		configureAppProtection(&st, presetRequest{Scanner: true, Logins: true})
		if st.Scanner.Action != "report" || (st.RateLimit != nil) != (app != "plex") {
			t.Fatal(app)
		}
	}
}

func TestPresetApplyPreviewUndo(t *testing.T) {
	s, tok := presetServer(t)
	os.MkdirAll(s.presetDir(), 0o755)
	os.WriteFile(filepath.Join(s.presetDir(), "test-compress.json"), []byte(`{
		"version": 1, "id": "test-compress", "name": "Test", "description": "Kompression an",
		"level": "safe", "site": {"compress": true}
	}`), 0o644)
	var reloaded bool
	for _, d := range []string{"a.example.com", "b.example.com"} {
		if _, err := s.Sites.Upsert(t.Context(), sites.Site{Domains: []string{d}, Mode: "proxy", Upstreams: []string{"127.0.0.1:8080"}, TLS: "auto", Enabled: true}, true, s.siteCommit(&reloaded)); err != nil {
			t.Fatal(err)
		}
	}
	fileA := filepath.Join(s.Paths.SitesDir, "a-example-com.caddy")
	original, err := os.ReadFile(fileA)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := call(http.MethodPost, "/api/presets/test-compress/preview", `{"sites":["a-example-com"]}`)
	changes, _ := out["changes"].([]any)
	if code != 200 || len(changes) != 1 || !strings.Contains(changes[0].(map[string]any)["diff"].(string), "+\tencode") {
		t.Fatalf("Vorschau: %d %v", code, out)
	}
	code, out = call(http.MethodPost, "/api/presets/test-compress/apply", `{"sites":["a-example-com"]}`)
	if code != 200 || out["changed"] != true {
		t.Fatalf("Anwenden: %d %v", code, out)
	}
	applied := out["applied"].(string)
	after, _ := os.ReadFile(fileA)
	if string(after) == string(original) {
		t.Fatal("Site-Datei unverändert")
	}
	if b, _ := s.Sites.Get("b-example-com"); b.Compress {
		t.Error("Site b wurde mitgeändert")
	}
	code, out = call(http.MethodPost, "/api/presets/applied/"+applied+"/undo", "")
	if code != 200 {
		t.Fatalf("Rückgängig: %d %v", code, out)
	}
	back, _ := os.ReadFile(fileA)
	if string(back) != string(original) {
		t.Errorf("nach Rückgängig nicht byte-gleich:\n%s\n---\n%s", original, back)
	}
	if code, _ = call(http.MethodPost, "/api/presets/applied/"+applied+"/undo", ""); code != http.StatusConflict {
		t.Errorf("zweites Rückgängig: %d", code)
	}
	code, out = call(http.MethodGet, "/api/presets", "")
	list, _ := out["presets"].([]any)
	if code != 200 || len(list) == 0 {
		t.Fatalf("Liste: %d %v", code, out)
	}
}

func TestPresetUndoRefusesLaterEdits(t *testing.T) {
	s, tok := presetServer(t)
	os.MkdirAll(s.presetDir(), 0o755)
	os.WriteFile(filepath.Join(s.presetDir(), "c.json"), []byte(`{"version":1,"id":"c","name":"C","description":"d","level":"safe","site":{"compress":true}}`), 0o644)
	var reloaded bool
	site, _ := s.Sites.Upsert(t.Context(), sites.Site{Domains: []string{"a.example.com"}, Mode: "proxy", Upstreams: []string{"127.0.0.1:8080"}, TLS: "auto", Enabled: true}, true, s.siteCommit(&reloaded))
	call := func(method, path string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	_, out := call(http.MethodPost, "/api/presets/c/apply")
	id := out["applied"].(string)
	site, _ = s.Sites.Get(site.ID)
	site.Upstreams = []string{"127.0.0.1:9090"}
	s.Sites.Upsert(t.Context(), site, false, s.siteCommit(&reloaded))
	if code, _ := call(http.MethodPost, "/api/presets/applied/"+id+"/undo"); code != http.StatusConflict {
		t.Fatalf("Konflikt nicht erkannt: %d", code)
	}
	if code, _ := call(http.MethodPost, "/api/presets/applied/"+id+"/undo?force=1"); code != 200 {
		t.Fatalf("force: %d", code)
	}
}

// Acceptance D1: baseline-hardening on one site – the preview shows exactly
// the changes, and after undo the site file is byte-identical.
func TestBaselineHardeningAcceptance(t *testing.T) {
	s, tok := presetServer(t)
	var reloaded bool
	for _, d := range []string{"test.example.com", "other.example.com"} {
		if _, err := s.Sites.Upsert(t.Context(), sites.Site{Domains: []string{d}, Mode: "proxy", Upstreams: []string{"127.0.0.1:8080"}, TLS: "auto", Enabled: true}, true, s.siteCommit(&reloaded)); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{}
	for _, f := range []string{filepath.Join(s.Paths.SitesDir, "test-example-com.caddy"), filepath.Join(s.Paths.SitesDir, "other-example-com.caddy"), s.Sites.GlobalFile(), s.Sites.FirewallFile()} {
		files[f], _ = os.ReadFile(f)
	}
	call := func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := call(http.MethodPost, "/api/presets/baseline-hardening/preview", `{"sites":["test-example-com"]}`)
	if code != 200 || out["problems"] != nil {
		t.Fatalf("Vorschau: %d %v", code, out)
	}
	changed := map[string]string{}
	for _, c := range out["changes"].([]any) {
		m := c.(map[string]any)
		changed[filepath.Base(m["file"].(string))] = m["diff"].(string)
	}
	if !strings.Contains(changed["test-example-com.caddy"], "+\t\tX-Content-Type-Options nosniff") ||
		!strings.Contains(changed["caddyevolved-global.caddy"], "+\t\tread_header 10s") ||
		!strings.Contains(changed["caddyevolved-firewall.caddy"], "scanner-user-agent") {
		t.Fatalf("Vorschau unvollständig: %v", changed)
	}
	// The firewall is host-wide: the other site only gains its import.
	if d := changed["other-example-com.caddy"]; strings.Contains(d, "X-Content-Type-Options") || !strings.Contains(d, "caddyevolved-firewall.caddy") {
		t.Fatalf("andere Site: %s", d)
	}
	code, out = call(http.MethodPost, "/api/presets/baseline-hardening/apply", `{"sites":["test-example-com"]}`)
	if code != 200 {
		t.Fatalf("Anwenden: %d %v", code, out)
	}
	for f, before := range files {
		now, _ := os.ReadFile(f)
		_, wanted := changed[filepath.Base(f)]
		if (string(now) != string(before)) != wanted {
			t.Errorf("%s: geändert=%v, laut Vorschau %v", filepath.Base(f), string(now) != string(before), wanted)
		}
	}
	if code, out = call(http.MethodPost, "/api/presets/applied/"+out["applied"].(string)+"/undo", ""); code != 200 {
		t.Fatalf("Rückgängig: %d %v", code, out)
	}
	for f, before := range files {
		if now, _ := os.ReadFile(f); string(now) != string(before) {
			t.Errorf("%s nach Rückgängig nicht byte-gleich", filepath.Base(f))
		}
	}
}
