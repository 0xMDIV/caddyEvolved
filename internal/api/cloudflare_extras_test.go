package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
