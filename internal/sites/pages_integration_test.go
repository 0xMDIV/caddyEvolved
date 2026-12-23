//go:build integration

package sites

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
)

// Acceptance I3: a dead backend shows the maintenance page, the LAN bypass
// the real answer, and refused requests keep their block reason.
func TestIntegrationPages(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
		}
		io.WriteString(w, "echte Antwort")
	}))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			dir := t.TempDir()
			opt := Options{Global: Global{ErrorPages: true, Firewall: Firewall{Enabled: true, BlockScannerAgents: true}}, AccessLog: filepath.Join(dir, "access.log"),
				FirewallPath: filepath.Join(dir, "fw.caddy"), ErrorPagesPath: filepath.Join(dir, ErrorPagesFileName)}
			opt.Global.Normalize()
			os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
			os.WriteFile(opt.ErrorPagesPath, []byte(RenderErrorPages(opt)), 0o644)
			list := map[string]*Site{
				"dead":    {},
				"auto":    {Maintenance: &Maintenance{Auto: true, Text: "Umzug {err.status_code} \"heute\" <b>"}},
				"bypass":  {Upstreams: []string{up}, Maintenance: &Maintenance{Enabled: true}},
				"closed":  {Upstreams: []string{up}, SecurityHeaders: HeadersStrict, Maintenance: &Maintenance{Enabled: true, NoBypass: true, Until: time.Now().Add(time.Hour)}},
				"normal":  {Upstreams: []string{up}},
				"off":     {NoErrorPages: true},
				"rawsite": {Mode: ModeRaw, Raw: "respond ok", Maintenance: &Maintenance{Enabled: true, NoBypass: true}},
			}
			url := map[string]string{}
			var cfg strings.Builder
			port := 0
			for id, s := range list {
				port = freePort(t)
				url[id] = fmt.Sprintf("http://127.0.0.1:%d", port)
				s.ID, s.Domains, s.TLS, s.Enabled = id, []string{fmt.Sprintf(":%d", port)}, TLSOff, true
				if s.Upstreams == nil && s.Mode == "" {
					s.Upstreams = []string{"127.0.0.1:1"}
				}
				s.Normalize()
				if err := s.Validate(); err != nil {
					t.Fatal(err)
				}
				cfg.WriteString(RenderWith(*s, nil, opt))
			}
			startCaddy(t, bin, dir, cfg.String(), port)
			get := func(id, path, accept, lang, agent string) (int, string, http.Header) {
				req, _ := http.NewRequest("GET", url[id]+path, nil)
				req.Header.Set("Accept", accept)
				req.Header.Set("Accept-Language", lang)
				req.Header.Set("User-Agent", agent)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(b), resp.Header
			}
			const htmlType = "text/html,*/*"
			for _, c := range []struct {
				id, path, accept, lang, agent string
				code                          int
				want                          string // "" = empty body
			}{
				{"dead", "/", htmlType, "de-DE,de", "Mozilla", 502, "<h1>Dienst nicht erreichbar</h1>"},
				{"dead", "/", htmlType, "fr", "Mozilla", 502, "<h1>Service unreachable</h1>"},
				{"dead", "/", "application/json", "de", "Mozilla", 502, ""},
				{"off", "/", htmlType, "de", "Mozilla", 502, ""},
				{"auto", "/", htmlType, "de", "Mozilla", 503, "Umzug &#123;err.status_code&#125; &#34;heute&#34; &lt;b&gt;"},
				{"auto", "/", "*/*", "de", "Mozilla", 503, ""},
				{"bypass", "/", htmlType, "de", "Mozilla", 200, "echte Antwort"},
				{"closed", "/", htmlType, "de", "Mozilla", 503, "Voraussichtlich wieder da"},
				{"closed", "/.env", htmlType, "de", "Mozilla", 404, ""},
				{"rawsite", "/", htmlType, "en", "Mozilla", 503, "<h1>Maintenance</h1>"},
				{"normal", "/", htmlType, "de", "Mozilla", 200, "echte Antwort"},
				{"normal", "/missing", htmlType, "de", "Mozilla", 404, "echte Antwort"}, // the app's own page stays
				{"normal", "/", htmlType, "de", "sqlmap/1.0", 403, "<h1>Kein Zugriff</h1>"},
			} {
				code, body, h := get(c.id, c.path, c.accept, c.lang, c.agent)
				if code != c.code || c.want == "" && body != "" || !strings.Contains(body, c.want) {
					t.Errorf("%s%s (%s, %s): %d %q", c.id, c.path, c.accept, c.lang, code, body)
				}
				if strings.Contains(body, "<h1>") {
					if !strings.Contains(body, "body{margin:0;") || h.Get("Content-Type") != "text/html; charset=utf-8" || len(h.Values("Content-Security-Policy")) != 1 || !strings.Contains(h.Get("Content-Security-Policy"), "style-src 'unsafe-inline'") {
						t.Errorf("%s: Seite unvollständig: %v\n%s", c.id, h, body)
					}
				}
				if c.id == "closed" && c.path == "/" && h.Get("Retry-After") == "" {
					t.Error("Retry-After fehlt")
				}
			}
			time.Sleep(300 * time.Millisecond)
			raw, _ := os.ReadFile(opt.AccessLog)
			found := false
			for _, l := range strings.Split(string(raw), "\n") {
				if e, ok := accesslog.Parse([]byte(l)); ok && e.Status == 403 {
					found = true
					if e.Block != accesslog.BlockScannerUA {
						t.Errorf("Grund verloren: %s", l)
					}
				}
			}
			if !found {
				t.Error("403 fehlt im Log")
			}
		})
	}
}
