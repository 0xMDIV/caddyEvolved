//go:build integration

package sites

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Acceptance H6: a guest from a blocked country reaches the site, everybody
// else and every other site stays blocked, and the link works from there.
func TestIntegrationGuests(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	var asked string
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Method + " " + r.URL.Path + "?" + r.URL.RawQuery + " " + r.Header.Get("X-Cev-Guest-Ip")
		w.WriteHeader(202)
	}))
	defer panel.Close()
	const guest, other = "203.0.113.5", "203.0.113.6"
	acl := &AccessList{ID: "x", Name: "x", Allow: []string{"192.0.2.0/24"}}
	run := func(t *testing.T, acl *AccessList, change func(*Options)) (string, string) {
		dir := t.TempDir()
		port := freePort(t)
		g := Global{RealIP: RealIP{Proxies: []string{"127.0.0.0/8"}}, Firewall: Firewall{Enabled: true, AllowCountries: []string{"DE"},
			CountrySource: CountryCDNHeader, CountryHeaderProvider: "custom", CountryHeader: "CF-IPCountry", CountryHeaderNets: []string{"127.0.0.0/8"}}}
		g.Normalize()
		log := filepath.Join(dir, "access.log")
		opt := Options{Global: g, FirewallPath: filepath.Join(dir, "firewall.caddy"), AccessLog: log, CFAccessVerify: panel.URL,
			Guests: map[string][]string{"c": {guest + "/32"}}, GuestLinks: map[string]bool{"c": true}}
		if change != nil {
			change(&opt)
		}
		os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
		cfg := "\x00{\n\tadmin off\n\tskip_install_trust\n" + indentGlobal(RenderGlobal(opt)) + "}\n\n"
		for i, id := range []string{"c", "d"} {
			host := []string{"127.0.0.1", "localhost"}[i]
			s := Site{ID: id, Domains: []string{fmt.Sprintf("%s:%d", host, port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true}
			s.Normalize()
			cfg += RenderWith(s, acl, opt) + "\n"
		}
		return startCaddy(t, bin, dir, cfg, port), log
	}
	get := func(base, method, path, ip string) int {
		req, _ := http.NewRequest(method, base+path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Cev-Guest-Ip", "9.9.9.9")
		req.Header.Set("CF-IPCountry", "CN")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	t.Run("Zugang", func(t *testing.T) {
		base, log := run(t, acl, nil)
		if c := get(base, "GET", "/", guest); c != 200 {
			t.Errorf("Gast: %d", c)
		}
		if c := get(base, "GET", "/", other); c != 403 {
			t.Errorf("andere Adresse: %d", c)
		}
		if c := get(strings.Replace(base, "127.0.0.1", "localhost", 1), "GET", "/", guest); c != 403 {
			t.Errorf("Gast auf anderer Site: %d", c)
		}
		const secret = "GEHEIMERGASTTOKEN123"
		if c := get(base, "POST", GuestPath+"?token="+secret, other); c != 202 || asked != "POST /api/guest?site=c&token="+secret+" "+other {
			t.Errorf("Gast-Link: %d %q", c, asked)
		}
		for i := 0; i < 30; i++ {
			if b, _ := os.ReadFile(log); strings.Contains(string(b), GuestPath) {
				if strings.Contains(string(b), secret) {
					t.Error("Token im Zugriffsprotokoll")
				}
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Error("Aufruf fehlt im Protokoll")
	})
	t.Run("abgelaufen", func(t *testing.T) {
		base, _ := run(t, acl, func(o *Options) { o.Guests, o.GuestLinks = nil, nil })
		if a, b := get(base, "GET", "/", guest), get(base, "GET", GuestPath+"?token=x", guest); a != 403 || b != 403 {
			t.Errorf("%d %d", a, b)
		}
	})
	t.Run("Bann und Passwort bleiben", func(t *testing.T) {
		locked := &AccessList{ID: "x", Name: "x", Allow: acl.Allow, Users: []ACLUser{{Username: "u", Hash: "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG"}}}
		base, _ := run(t, locked, nil)
		if c := get(base, "GET", "/", guest); c != 401 {
			t.Errorf("Passwort umgangen: %d", c)
		}
		base, _ = run(t, nil, func(o *Options) { o.Global.Firewall.AutoBan.Enabled, o.AutoBanned = true, []string{guest} })
		if c := get(base, "GET", "/", guest); c != 403 {
			t.Errorf("gebannter Gast: %d", c)
		}
	})
}
