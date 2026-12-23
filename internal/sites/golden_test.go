package sites

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/golden")

// goldenOptions resemble a live install: shared access log, firewall with an
// allowlist (LAN/home), GeoIP, a trusted proxy provider.
func goldenOptions() Options {
	f := Firewall{
		Enabled:        true,
		Allow:          []string{"192.168.10.0/24", "203.0.113.50"},
		BlockCountries: []string{"CN", "RU"},
		AutoBan:        AutoBan{Enabled: true, Traps: []string{"/wp-login.php"}, Strikes: 20, StrikeMinutes: 10},
	}
	f.Normalize()
	return Options{
		AccessLog:     "/var/log/caddy/access.log",
		Global:        Global{Firewall: f},
		Caps:          Caps{Geo: true},
		GeoDB:         "/var/lib/caddy/geoip/country.mmdb",
		FirewallPath:  "/etc/caddy/caddyevolved-firewall.caddy",
		FirewallLists: map[string][]string{},
	}
}

// goldenSites are the typical shapes: plain proxy, the vaultwarden setup
// (WAF with methods, exclusion, defender, admin block in extra), ACL, rate
// limit, static, redirect.
func goldenSites() map[string]struct {
	site Site
	acl  *AccessList
} {
	return map[string]struct {
		site Site
		acl  *AccessList
	}{
		"proxy": {site: Site{ID: "proxy", Domains: []string{"app.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.5:8080"}, Compress: true, Enabled: true}},
		"vaultwarden": {site: Site{
			ID: "vaultwarden", Domains: []string{"vault.example.com"}, Mode: ModeProxy, Upstreams: []string{"192.168.10.132:8090"}, Enabled: true,
			WAF: &WAF{Enabled: true, Mode: "block", Methods: []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH"},
				PathExcludes: []WAFPathExclude{{Path: "/api", IDs: []int{942290}}, {Path: "/identity", IDs: []int{942290}}}},
			Defender: &Defender{Enabled: true, Responder: "block", Ranges: []string{"openai", "deepseek", "githubcopilot"}},
			Extra:    "@vw_admin path /admin*\nhandle @vw_admin {\n\tlog_append cev_block admin-path-blocked\n\trespond 404\n}",
		}},
		"acl": {site: Site{ID: "intern", Domains: []string{"intern.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.6:80"}, AccessList: "lan", Enabled: true},
			acl: &AccessList{ID: "lan", Name: "LAN", Allow: []string{"192.168.10.0/24"}, DenyCountries: []string{"KP"}}},
		"ratelimit": {site: Site{ID: "api", Domains: []string{"api.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.7:3000"}, Enabled: true,
			RateLimit: &RateLimit{Enabled: true, Events: 100, Window: "1m", Rules: []RateRule{{Paths: []string{"/login"}, Methods: []string{"POST"}, Events: 5, Window: "1m"}}}}},
		"static":   {site: Site{ID: "static", Domains: []string{"www.example.com"}, Mode: ModeStatic, Root: "/srv/www", Enabled: true}},
		"redirect": {site: Site{ID: "old", Domains: []string{"old.example.com"}, Mode: ModeRedirect, RedirectTo: "https://www.example.com", Enabled: true}},
	}
}

func TestGoldenSites(t *testing.T) {
	opt := goldenOptions()
	for name, c := range goldenSites() {
		t.Run(name, func(t *testing.T) {
			s := c.site
			s.Normalize()
			if err := s.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			var acl *AccessList
			if c.acl != nil {
				a := *c.acl
				a.Normalize()
				acl = &a
			}
			checkGolden(t, name+".caddy", RenderWith(s, acl, opt))
		})
	}
	t.Run("firewall", func(t *testing.T) {
		o := opt
		o.AutoBanned = []string{"198.51.100.9"}
		checkGolden(t, "firewall.caddy", RenderFirewall(o))
	})
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (mit -update anlegen)", err)
	}
	if string(want) != got {
		t.Errorf("%s weicht ab – absichtlich? Dann go test ./internal/sites -run Golden -update\n--- erwartet\n%s\n--- erhalten\n%s", name, want, got)
	}
}
