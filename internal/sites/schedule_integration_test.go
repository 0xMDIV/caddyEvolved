//go:build integration

package sites

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Acceptance I4 with a real caddy, and the status page of I5.
func TestIntegrationPagesSchedule(t *testing.T) {
	bin := integrationBins(t)[0]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Method+" "+r.URL.String()) }))
	defer app.Close()
	run := func(s Site, opt Options) func(ip string) (int, string, string) {
		port := freePort(t)
		s.ID, s.Domains, s.TLS, s.Enabled = "a", []string{fmt.Sprintf(":%d", port)}, TLSOff, true
		s.Normalize()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		g := Global{RealIP: RealIP{Proxies: []string{"127.0.0.0/8"}}}
		g.Normalize()
		opt.Global = g
		base := startCaddy(t, bin, t.TempDir(), "\x00{\n\tadmin off\n\tskip_install_trust\n"+indentGlobal(RenderGlobal(opt))+"}\n\n"+RenderWith(s, nil, opt), port)
		return func(ip string) (int, string, string) {
			req, _ := http.NewRequest("GET", base+"/x?site=other", nil)
			req.Header.Set("X-Forwarded-For", ip)
			req.Header.Set("Accept", "text/html")
			req.Header.Set("Accept-Language", "de")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b), resp.Header.Get("Retry-After")
		}
	}
	noon := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	site := func(block bool) Site {
		return Site{Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(app.URL, "http://")}, Schedule: &Schedule{Zone: "UTC", Block: block, Windows: []Window{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "18:00", To: "23:00"}}}}
	}
	get := run(site(false), Options{Now: noon, NeverBan: []string{"198.51.100.9/32"}})
	if c, b, retry := get("203.0.113.5"); c != 503 || !strings.Contains(b, "22.12.2026 18:00") || retry != "Tue, 22 Dec 2026 18:00:00 GMT" {
		t.Errorf("12 Uhr: %d %s %s", c, retry, b)
	}
	for _, ip := range []string{"192.168.1.5", "198.51.100.9"} {
		if c, _, _ := get(ip); c != 200 {
			t.Errorf("%s um 12 Uhr: %d", ip, c)
		}
	}
	if c, _, _ := run(site(false), Options{Now: noon.Add(7 * time.Hour)})("203.0.113.5"); c != 200 {
		t.Errorf("19 Uhr: %d", c)
	}
	if c, _, _ := run(site(true), Options{Now: noon})("203.0.113.5"); c != 403 {
		t.Errorf("gesperrt: %d", c)
	}
	status := Site{Mode: ModeStatus, Status: &StatusPage{Entries: []StatusEntry{{Site: "x", Name: "X"}}}}
	if c, b, _ := run(status, Options{CFAccessVerify: app.URL})("203.0.113.5"); c != 200 || b != "GET /api/status-page?site=a" {
		t.Errorf("Statusseite: %d %s", c, b)
	}
}
