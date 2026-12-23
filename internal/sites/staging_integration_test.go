//go:build integration

package sites

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Acceptance I6 with a real caddy: the WAF of the new version blocks on the
// test address only, and only the own network gets there.
func TestIntegrationPagesStaging(t *testing.T) {
	bin := integrationBins(t)[0]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer app.Close()
	port, test := freePort(t), freePort(t)
	live := Site{ID: "a", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(app.URL, "http://")}, TLS: TLSOff, Enabled: true}
	next := live
	next.WAF = &WAF{Enabled: true, Mode: "block"}
	stage := Stage(next, fmt.Sprintf(":%d", test), false, time.Time{})
	g := Global{RealIP: RealIP{Proxies: []string{"127.0.0.0/8"}}}
	g.Normalize()
	opt := Options{Global: g}
	cfg := "\x00{\n\tadmin off\n\tskip_install_trust\n\torder coraza_waf first\n" + indentGlobal(RenderGlobal(opt)) + "}\n\n"
	for _, s := range []Site{live, stage} {
		s.Normalize()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		cfg += RenderWith(s, nil, opt) + "\n"
	}
	startCaddy(t, bin, t.TempDir(), cfg, port)
	get := func(port int, ip string) int {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/?q=%%27%%20OR%%201%%3D1%%20UNION%%20SELECT%%20password%%20FROM%%20users--", port), nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(port, "192.168.1.5"); c != 200 {
		t.Errorf("laufende Site: %d", c)
	}
	if c := get(test, "192.168.1.5"); c != 403 {
		t.Errorf("Testversion: %d", c)
	}
	if c := get(test, "203.0.113.5"); c != 404 {
		t.Errorf("Testversion von außen: %d", c)
	}
}
