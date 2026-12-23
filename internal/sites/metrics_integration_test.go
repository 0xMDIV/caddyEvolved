//go:build integration

package sites

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Acceptance D14 (caddy side): the metrics listener answers the LAN with
// Prometheus metrics per host and everyone else with 403; the public site
// has no /metrics.
func TestIntegrationMetricsLANOnly(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	port, mport := freePort(t), freePort(t)
	s := Site{ID: "m", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true}
	s.Normalize()
	run := func(allow []string) (string, string) {
		g := Global{Metrics: Metrics{Enabled: true, Port: mport, Allow: allow}}
		g.Normalize()
		if err := g.Validate(); err != nil {
			t.Fatal(err)
		}
		o := Options{Global: g}
		cfg := "\x00{\n\tadmin off\n\tskip_install_trust\n" + indentGlobal(RenderGlobal(o)) + "}\n\n" + RenderWith(s, nil, o) + "\n" + RenderMetricsSite(o)
		dir := t.TempDir()
		base := startCaddy(t, bin, dir, cfg, port)
		return base, fmt.Sprintf("http://127.0.0.1:%d", mport)
	}
	base, metrics := run(nil)
	http.Get(base + "/")
	resp, err := http.Get(metrics + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "caddy_http_requests_total") || !strings.Contains(string(body), `host=`) {
		t.Fatalf("LAN: %d %s", resp.StatusCode, tailStr(string(body), 500))
	}
	if r, _ := http.Get(base + "/metrics"); r != nil && strings.Contains(readAll(r), "caddy_http_requests_total") {
		t.Error("öffentliche Site liefert Metriken")
	}
}

func TestIntegrationMetricsRefusesOthers(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	port, mport := freePort(t), freePort(t)
	s := Site{ID: "m", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true}
	s.Normalize()
	g := Global{Metrics: Metrics{Enabled: true, Port: mport, Allow: []string{"10.99.0.0/24"}}}
	g.Normalize()
	o := Options{Global: g}
	cfg := "\x00{\n\tadmin off\n\tskip_install_trust\n" + indentGlobal(RenderGlobal(o)) + "}\n\n" + RenderWith(s, nil, o) + "\n" + RenderMetricsSite(o)
	startCaddy(t, bin, t.TempDir(), cfg, port)
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", mport))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Errorf("nicht erlaubtes Netz: %d", resp.StatusCode)
	}
}

func readAll(r *http.Response) string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}
