//go:build integration

package sites

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Acceptance D17: the CDN header decides only when the direct connection
// comes from the CDN. Loopback plays the CDN (trusted proxy, sends the
// visitor in X-Forwarded-For); a second run trusts the header only from
// 10.99.0.0/24, so the same request stands for a direct call with a forged
// CF-IPCountry.
func TestIntegrationCountryFromHeader(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	run := func(t *testing.T, f Firewall) func(country string) int {
		dir := t.TempDir()
		port := freePort(t)
		f.Enabled = true
		g := Global{Firewall: f, RealIP: RealIP{Proxies: []string{"127.0.0.0/8"}}}
		g.Normalize()
		if err := g.Validate(); err != nil {
			t.Fatal(err)
		}
		opt := Options{Global: g, FirewallPath: filepath.Join(dir, "firewall.caddy"), AccessLog: filepath.Join(dir, "access.log")}
		os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
		s := Site{ID: "c", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true}
		s.Normalize()
		cfg := "\x00{\n\tadmin off\n\tskip_install_trust\n" + indentGlobal(RenderGlobal(opt)) + "}\n\n" + RenderWith(s, nil, opt)
		base := startCaddy(t, bin, dir, cfg, port)
		return func(country string) int {
			req, _ := http.NewRequest("GET", base+"/", nil)
			req.Header.Set("X-Forwarded-For", "203.0.113.5")
			if country != "" {
				req.Header.Set("CF-IPCountry", country)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
	}
	t.Run("über das CDN", func(t *testing.T) {
		get := run(t, Firewall{AllowCountries: []string{"DE"}, CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "CF-IPCountry", CountryHeaderNets: []string{"127.0.0.0/8"}})
		for c, want := range map[string]int{"DE": 200, "de": 200, "CN": 403, "XX": 403, "T1": 403, "": 403} {
			if got := get(c); got != want {
				t.Errorf("Land %q: %d, erwartet %d", c, got, want)
			}
		}
	})
	t.Run("Sperrliste über das CDN", func(t *testing.T) {
		get := run(t, Firewall{BlockCountries: []string{"CN"}, CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "CF-IPCountry", CountryHeaderNets: []string{"127.0.0.0/8"}})
		for c, want := range map[string]int{"DE": 200, "CN": 403, "T1": 403} {
			if got := get(c); got != want {
				t.Errorf("Land %q: %d, erwartet %d", c, got, want)
			}
		}
	})
	t.Run("direkt mit gefälschtem Header", func(t *testing.T) {
		get := run(t, Firewall{AllowCountries: []string{"DE"}, CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "CF-IPCountry", CountryHeaderNets: []string{"10.99.0.0/24"}})
		if got := get("DE"); got != 403 {
			t.Errorf("gefälschtes DE von außerhalb des CDN: %d, erwartet 403", got)
		}
	})
}

// The fallback mode combines "not {trusted}" and "not maxmind" in one
// matcher; caddy must accept and adapt it (both must fail to match).
func TestIntegrationCountryFallbackAdapts(t *testing.T) {
	bin := integrationBins(t)[0]
	dir := t.TempDir()
	f := Firewall{Enabled: true, AllowCountries: []string{"DE"}, CountrySource: CountryCDNWithFallback, CountryHeaderProvider: "cloudflare"}
	g := Global{Firewall: f}
	g.Normalize()
	opt := Options{Global: g, Caps: Caps{Geo: true}, GeoDB: filepath.Join(dir, "country.mmdb"), FirewallPath: filepath.Join(dir, "firewall.caddy")}
	os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
	s := Site{ID: "c", Domains: []string{":8080"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:9"}, TLS: TLSOff, Enabled: true}
	s.Normalize()
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte("{\n\tadmin off\n}\n\n"+RenderWith(s, nil, opt)), 0o644)
	out, err := exec.Command(bin, "adapt", "--config", cfg, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	js := string(out)
	i := strings.Index(js, `"maxmind_geolocation"`)
	if i < 0 {
		t.Fatalf("maxmind fehlt:\n%s", tailStr(js, 3000))
	}
	t.Logf("%s", js[max(0, i-400):min(len(js), i+200)])
}
