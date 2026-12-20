package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"caddyevolved/internal/cloudflare"
	"caddyevolved/internal/sites"
)

func TestCloudflarePurgeAndStatus(t *testing.T) {
	s, _ := presetServer(t)
	var purged string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/zones") && r.URL.Path == "/zones":
			io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.com"}],"result_info":{"page":1,"total_pages":1}}`)
		case r.URL.Path == "/zones/z1/purge_cache":
			b, _ := io.ReadAll(r.Body)
			purged = string(b)
			io.WriteString(w, `{"success":true,"result":{"id":"p"}}`)
		case r.URL.Path == "/zones/z1/settings/tls_client_auth":
			io.WriteString(w, `{"success":true,"result":{"id":"tls_client_auth","value":"off"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s.cloudflareAPI = srv.URL
	if err := cloudflare.SaveConfig(s.cloudflareFile(), cloudflare.Config{APIToken: "tok"}); err != nil {
		t.Fatal(err)
	}
	site := sites.Site{ID: "vw", Domains: []string{"vault.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"10.0.0.5:80"}, Enabled: true,
		Cloudflare: &sites.CloudflareDNS{Proxied: true}, ClientAuth: &sites.ClientAuth{Mode: "cloudflare-global"}}
	if _, err := s.Sites.Upsert(t.Context(), site, true, nil); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/sites/vw/cloudflare/purge", nil)
	req.SetPathValue("id", "vw")
	rec := httptest.NewRecorder()
	s.handleCloudflarePurge(rec, req)
	if rec.Code != 200 || purged != `{"hosts":["vault.example.com"]}` {
		t.Fatalf("%d %s / %s", rec.Code, rec.Body, purged)
	}
	rec = httptest.NewRecorder()
	s.handleCloudflareStatus(rec, httptest.NewRequest(http.MethodGet, "/api/cloudflare/status", nil))
	var st struct {
		Sites []cfSiteStatus `json:"sites"`
	}
	json.Unmarshal(rec.Body.Bytes(), &st)
	if len(st.Sites) != 1 || st.Sites[0].ZoneAOP != "off" || !strings.Contains(strings.Join(st.Sites[0].Warnings, " "), "Zone aus") {
		t.Errorf("%s", rec.Body)
	}
}

func TestCFAccessVerifyOnlyLoopback(t *testing.T) {
	s, _ := presetServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/cf-access/verify?site=x", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	rec := httptest.NewRecorder()
	s.handleCFAccessVerify(rec, req)
	if rec.Code != 403 {
		t.Errorf("von außen: %d", rec.Code)
	}
	req.RemoteAddr = "127.0.0.1:4444"
	rec = httptest.NewRecorder()
	s.handleCFAccessVerify(rec, req)
	if rec.Code != 403 {
		t.Errorf("unbekannte Site: %d", rec.Code)
	}
	s.Bind, s.Port, s.Insecure = "", 8484, false
	if got := s.cfAccessBase(); got != "https://127.0.0.1:8484" {
		t.Error(got)
	}
}

func TestCFMirror(t *testing.T) {
	s, _ := presetServer(t)
	var put string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/accounts":
			io.WriteString(w, `{"success":true,"result":[{"id":"0123456789abcdef0123456789abcdef","name":"home"}]}`)
		case r.URL.Path == "/accounts/0123456789abcdef0123456789abcdef/rules/lists" && r.Method == "GET":
			io.WriteString(w, `{"success":true,"result":[]}`)
		case r.URL.Path == "/accounts/0123456789abcdef0123456789abcdef/rules/lists" && r.Method == "POST":
			io.WriteString(w, `{"success":true,"result":{"id":"l1","name":"caddyevolved_blocked","kind":"ip"}}`)
		case r.URL.Path == "/accounts/0123456789abcdef0123456789abcdef/rules/lists/l1/items" && r.Method == "PUT":
			b, _ := io.ReadAll(r.Body)
			put = string(b)
			io.WriteString(w, `{"success":true,"result":{"operation_id":"op"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s.cloudflareAPI = srv.URL
	cloudflare.SaveConfig(s.cloudflareFile(), cloudflare.Config{APIToken: "tok"})
	g := s.loadGlobal()
	g.Firewall = sites.Firewall{Enabled: true, Block: []string{"45.155.205.11", "45.155.206.0/24", "10.0.0.0/8", "1.0.0.0/4", "45.155.205.11"}}
	g.Normalize()
	if _, err := s.applyGlobal(t.Context(), g, "test"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.handleCFMirrorSave(rec, httptest.NewRequest(http.MethodPut, "/api/cloudflare/mirror", strings.NewReader(`{"enabled":true}`)))
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	m, err := s.syncCFMirror(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if put != `[{"ip":"45.155.205.11"},{"ip":"45.155.206.0/24"}]` || m.LastCount != 2 {
		t.Errorf("Einträge: %s (%d)", put, m.LastCount)
	}
	put = ""
	s.syncCFMirror(t.Context(), false)
	if put != "" {
		t.Error("unverändert erneut gesendet")
	}
	if fi, _ := os.Stat(s.cfMirrorFile()); fi.Mode().Perm() != 0o600 {
		t.Error("Rechte")
	}
}
