// Package score rates how well a site is protected (H4): points per check,
// a grade from A to F and, where possible, the change that repairs a gap.
// It only reads the configuration; it does not probe anything.
package score

import (
	"encoding/json"
	"strings"

	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
)

// States of a check.
const (
	OK      = "ok"
	Partial = "partial"
	Missing = "missing"
)

// Check is one rated point. Checks that do not apply are left out.
type Check struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Points int    `json:"points"`
	Max    int    `json:"max"` // 0 for a pure deduction
	// Variant picks the explanation when a state has several causes.
	Variant string `json:"variant,omitempty"`
	// Fix is the change that repairs it; nil means it needs a decision.
	Fix *Fix `json:"fix,omitempty"`
}

// Fix is a shipped preset or a small patch in preset form.
type Fix struct {
	Preset string                `json:"preset,omitempty"`
	Patch  *presets.ConfigPreset `json:"-"`
}

// Score is the result for one site.
type Score struct {
	Site   string  `json:"site"`
	Grade  string  `json:"grade"` // A–F, "" when it cannot be rated
	Points int     `json:"points"`
	Checks []Check `json:"checks"`
}

// Env is what the rating knows besides the site.
type Env struct {
	Global  sites.Global
	ACLs    []sites.AccessList
	Presets []presets.ConfigPreset
	// DNS says whether a DNS plugin is built in (wildcard certificates).
	DNS bool
}

func patch(check, site, global string) *Fix {
	p := &presets.ConfigPreset{Version: presets.FormatVersion, ID: "fix-" + check, Name: "Fix " + check, Description: "Repairs the score check " + check + ".", Level: presets.LevelMedium}
	if site != "" {
		p.Site = json.RawMessage(site)
	}
	if global != "" {
		p.Global = json.RawMessage(global)
	}
	return &Fix{Patch: p}
}

// guardPenalty: files like .env become reachable below the open paths.
const guardPenalty = 10

// Rate rates one site.
func Rate(s sites.Site, env Env) Score {
	out := Score{Site: s.ID, Checks: []Check{}}
	if s.Mode == sites.ModeRaw {
		return out // own configuration: nothing to read reliably
	}
	add := func(id, state string, points, max int, variant string, fix *Fix) {
		out.Checks = append(out.Checks, Check{ID: id, State: state, Points: points, Max: max, Variant: variant, Fix: fix})
	}
	yes := func(id string, max int, ok bool, variant string, fix *Fix) {
		if ok {
			add(id, OK, max, max, "", nil)
		} else {
			add(id, Missing, 0, max, variant, fix)
		}
	}
	appID := s.App
	if appID == "" && s.WAF != nil {
		appID = s.WAF.Profile
	}
	tmpl, known := presets.ForApp(env.Presets, appID)
	var appSite sites.Site
	if known {
		json.Unmarshal(tmpl.Site, &appSite)
	}
	content := s.Mode != sites.ModeRedirect

	switch {
	case s.TLS == sites.TLSOff && s.Tailnet == "":
		add("tls", Missing, 0, 20, "", nil)
	case !env.Global.Hardening.Enabled:
		add("tls", Partial, 15, 20, "", patch("tls", "", `{"hardening":{"enabled":true}}`))
	default:
		add("tls", OK, 20, 20, "", nil)
	}
	yes("headers", 15, s.SecurityHeaders != sites.HeadersOff, "", &Fix{Preset: "standard-security-headers"})

	if content {
		wafFix := func(def string) *Fix {
			if s.WAF == nil || s.WAF.Profile == "" {
				if _, ok := presets.Find(env.Presets, "waf-profile-"+appID); ok {
					return &Fix{Preset: "waf-profile-" + appID}
				}
			}
			return &Fix{Preset: def}
		}
		switch {
		case s.WAF == nil || !s.WAF.Enabled:
			add("waf", Missing, 0, 15, "", wafFix("waf-detection-only"))
		case s.WAF.Mode == "detect":
			add("waf", Partial, 6, 15, "", &Fix{Preset: "waf-blocking"})
		default:
			add("waf", OK, 15, 15, "", nil)
		}
		yes("rate-limit", 10, s.RateLimit != nil && s.RateLimit.Enabled, "", &Fix{Preset: "standard-rate-limit"})
	}

	// Only behind a CDN can someone bypass it.
	if cdn := env.Global.RealIP.Providers; len(cdn) > 0 && s.Tailnet == "" {
		edge := env.Global.EdgeOnly.Enabled
		if s.EdgeOnly != nil {
			edge = s.EdgeOnly.Enabled
		}
		p, _ := json.Marshal(map[string]any{"edgeOnly": map[string]any{"enabled": true, "providers": cdn}})
		yes("origin", 15, edge || s.ClientAuth != nil, "", patch("origin", string(p), ""))
	}

	if s.Mode == sites.ModeProxy || s.Mode == sites.ModeWebDAV {
		restricted := false
		for _, a := range env.ACLs {
			if a.ID == s.AccessList {
				restricted = len(a.Users) > 0 || len(a.Allow) > 0
			}
		}
		yes("login", 15, restricted || s.Login != nil || s.CFAccess != nil || s.Tailnet != "" || s.OwnLogin || known && tmpl.App.OwnLogin, "", nil)
	}
	if known && appSite.AdminPaths != nil {
		// Keep the site's own paths next to the template's.
		paths := append([]string{}, appSite.AdminPaths.Paths...)
		lan := false
		if s.AdminPaths != nil {
			paths, lan = append(paths, s.AdminPaths.Paths...), s.AdminPaths.AllowLAN
		}
		p, _ := json.Marshal(map[string]any{"adminPaths": sites.AdminPaths{Paths: paths, AllowLAN: lan}})
		yes("admin-paths", 10, s.BlocksPaths(appSite.AdminPaths.Paths), "", patch("admin-paths", string(p), ""))
	}
	if s.Mode == sites.ModeProxy {
		var fix *Fix
		if known && appSite.HealthURI != "" {
			p, _ := json.Marshal(map[string]any{"healthUri": appSite.HealthURI, "healthInterval": appSite.HealthInterval, "healthTimeout": appSite.HealthTimeout})
			fix = patch("health", string(p), "")
		}
		yes("health", 5, s.HealthURI != "", "", fix)
	}
	if hidden, applies := subdomainsHidden(s, env.Global.Wildcards); applies {
		var fix *Fix
		if env.DNS {
			fix = &Fix{Preset: "wildcard-certificate-per-domain"}
		}
		yes("wildcard", 5, hidden, "", fix)
	}
	if len(s.GuardOpenPaths) > 0 && content {
		add("file-guard", Missing, -guardPenalty, 0, "", nil)
	}

	points, max := 0, 0
	for _, c := range out.Checks {
		points += c.Points
		max += c.Max
	}
	out.Points = min(100, (points*100+max/2)/max)
	if out.Points < 0 {
		out.Points = 0
	}
	out.Grade = grade(out.Points)
	if s.TLS == sites.TLSOff && s.Tailnet == "" && out.Grade < "D" {
		out.Grade = "D" // unencrypted traffic outweighs the rest
	}
	return out
}

func grade(points int) string {
	for _, g := range []struct {
		from  int
		grade string
	}{{90, "A"}, {78, "B"}, {64, "C"}, {50, "D"}, {35, "E"}} {
		if points >= g.from {
			return g.grade
		}
	}
	return "F"
}

// subdomainsHidden reports whether every public subdomain of the site is
// served by a wildcard certificate; applies is false without any.
func subdomainsHidden(s sites.Site, wildcards []sites.Wildcard) (hidden, applies bool) {
	hidden = true
	for _, d := range s.Domains {
		one := s
		one.Domains = []string{d}
		if strings.HasPrefix(d, "*.") || len(sites.SuggestWildcards([]sites.Site{one}, nil)) == 0 {
			continue
		}
		applies = true
		covered := false
		for _, w := range wildcards {
			covered = covered || w.Covers(d)
		}
		hidden = hidden && covered
	}
	return hidden, applies
}
