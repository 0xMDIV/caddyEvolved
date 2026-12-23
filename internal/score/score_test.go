package score

import (
	"testing"

	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
)

func env(t *testing.T) Env {
	list, errs := presets.Load("")
	if errs != nil {
		t.Fatal(errs)
	}
	return Env{Presets: list, DNS: true}
}

func check(s Score, id string) *Check {
	for i := range s.Checks {
		if s.Checks[i].ID == id {
			return &s.Checks[i]
		}
	}
	return nil
}

func vault() sites.Site {
	return sites.Site{ID: "vault", Domains: []string{"vault.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: sites.TLSDNS, DNSProvider: "cloudflare", Enabled: true,
		WAF: &sites.WAF{Enabled: true, Profile: "vaultwarden"}, Extra: "@vw_admin path /admin*\nhandle @vw_admin {\n\tlog_append cev_block admin-path-blocked\n\trespond 404\n}"}
}

// Acceptance H4: vaultwarden gets a score with concrete points, and every
// offered fix raises it.
func TestVaultwardenAndEveryFixRaises(t *testing.T) {
	e := env(t)
	e.Global.RealIP.Providers = []string{"cloudflare"}
	s := vault()
	r := Rate(s, e)
	if r.Grade == "" || r.Grade == "A" {
		t.Fatalf("%+v", r)
	}
	for id, state := range map[string]string{"tls": Partial, "headers": Missing, "waf": OK, "rate-limit": Missing, "origin": Missing, "login": OK, "admin-paths": OK, "health": Missing, "wildcard": Missing} {
		if c := check(r, id); c == nil || c.State != state {
			t.Errorf("%s: %+v, erwartet %s", id, c, state)
		}
	}
	list := []sites.Site{s}
	for i := 0; i < 20; i++ {
		var fix *Fix
		var id string
		for _, c := range r.Checks {
			if c.State != OK && c.Fix != nil {
				fix, id = c.Fix, c.ID
			}
		}
		if fix == nil {
			break
		}
		p := fix.Patch
		if p == nil {
			x, ok := presets.Find(e.Presets, fix.Preset)
			if !ok {
				t.Fatalf("Preset %s fehlt", fix.Preset)
			}
			p = &x
		}
		res, err := presets.Apply(e.Presets, *p, e.Global, list, []string{"vault"})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if err := res.Sites[0].Validate(); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if err := res.Global.Validate(); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		e.Global, list = res.Global, res.Sites
		next := Rate(list[0], e)
		if next.Points <= r.Points {
			t.Fatalf("%s hebt den Score nicht: %d → %d", id, r.Points, next.Points)
		}
		r = next
	}
	if r.Grade != "A" || r.Points != 100 {
		t.Errorf("nach allen Korrekturen: %+v", r)
	}
}

func TestDeductionsAndSpecialSites(t *testing.T) {
	e := env(t)
	s := vault()
	before := Rate(s, e)
	if check(before, "origin") != nil {
		t.Error("ohne CDN gibt es nichts zu umgehen")
	}
	s.GuardOpenPaths = []string{"/dav"}
	if after := Rate(s, e); after.Points >= before.Points || check(after, "file-guard") == nil {
		t.Errorf("offener Dateischutz kostet nichts: %d → %d", before.Points, after.Points)
	}
	if r := Rate(sites.Site{Mode: sites.ModeRaw}, e); r.Grade != "" {
		t.Errorf("raw bewertet: %+v", r)
	}
	if r := Rate(sites.Site{ID: "r", Domains: []string{"example.com"}, Mode: sites.ModeRedirect, TLS: sites.TLSAuto, SecurityHeaders: "standard"}, Env{}); check(r, "waf") != nil || check(r, "login") != nil || r.Grade != "B" {
		t.Errorf("redirect: %+v", r)
	}
	full := vault()
	full.TLS, full.SecurityHeaders, full.HealthURI, full.RateLimit = sites.TLSOff, "standard", "/alive", &sites.RateLimit{Enabled: true}
	if r := Rate(full, Env{Presets: e.Presets}); r.Grade < "D" {
		t.Errorf("ohne TLS: %+v", r)
	}
	unknown := sites.Site{ID: "x", Domains: []string{"x.lan"}, Mode: sites.ModeProxy, TLS: sites.TLSInternal}
	if r := Rate(unknown, e); check(r, "login").State != Missing || check(r, "wildcard") != nil || check(r, "admin-paths") != nil {
		t.Errorf("unbekannte App: %+v", r)
	}
	unknown.OwnLogin = true
	if check(Rate(unknown, e), "login").State != OK {
		t.Error("ownLogin wirkt nicht")
	}
}
