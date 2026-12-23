package api

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
)

// agentRisk is the class of a call for the agent: riskOf, and a plain write
// becomes never-autonomous when it would loosen the protection of a site.
// "Switching off protection always stays a proposal" depends on this.
func (s *Server) agentRisk(t mcpTool, args map[string]any) string {
	r := riskOf(t, args)
	if r != RiskWrite {
		return r
	}
	safe := true
	switch t.Name {
	case "update_site":
		safe = s.siteArgsSafe(argString(args, "id"), args)
	case "try_site_change":
		safe = args["public"] != true && s.siteArgsSafe(argString(args, "id"), args["site"])
	case "apply_site_change":
		id := argString(args, "id")
		live, err := s.Sites.Get(id)
		test, terr := s.Sites.Get(sites.StagingID(id))
		safe = err == nil && terr == nil && test.Staging != nil && test.Staging.Of == id && test.Staging.Final != nil
		if safe {
			final := *test.Staging.Final
			final.Enabled = live.Enabled // applying does not switch the site
			safe = keepsProtection(live, final)
		}
	case "apply_preset":
		safe = s.presetSafe(args)
	}
	if !safe {
		return RiskNever
	}
	return RiskWrite
}

// siteArgsSafe compares a site object from a tool call with the live site.
func (s *Server) siteArgsSafe(id string, v any) bool {
	live, err := s.Sites.Get(id)
	if err != nil {
		return false
	}
	data, _ := json.Marshal(v)
	var next sites.Site
	if json.Unmarshal(data, &next) != nil {
		return false
	}
	return keepsProtection(live, next)
}

// presetSafe: the preset touches no host-wide option and loosens no site.
func (s *Server) presetSafe(args map[string]any) bool {
	list, _ := s.loadPresets()
	p, ok := presets.Find(list, argString(args, "id"))
	cur, err := s.Sites.List()
	if !ok || err != nil {
		return false
	}
	var ids []string
	raw, _ := args["sites"].([]any)
	for _, x := range raw {
		id, _ := x.(string)
		ids = append(ids, id)
	}
	res, err := presets.Apply(list, p, s.loadGlobal(), cur, ids)
	if err != nil || res.GlobalChanged {
		return false
	}
	for _, next := range res.Sites {
		i := slices.IndexFunc(cur, func(x sites.Site) bool { return x.ID == next.ID })
		if i < 0 || !keepsProtection(cur[i], next) {
			return false
		}
	}
	return true
}

// keepsProtection reports whether next is at least as protected as live.
// Only the fields named here may differ, and those with a direction only
// towards more protection; every other field, also a future one, has to stay.
func keepsProtection(live, next sites.Site) bool {
	live.Normalize()
	next.Normalize()
	for _, d := range next.Domains {
		if !slices.Contains(live.Domains, d) && strings.ContainsAny(d, ":/*") {
			return false // another port or plain http
		}
	}
	next.ID, next.Domains, next.UpdatedAt, next.Staging = live.ID, live.Domains, time.Time{}, nil
	live.UpdatedAt, live.Staging = time.Time{}, nil
	next.LBPolicy, next.HealthURI, next.HealthInterval, next.HealthTimeout = live.LBPolicy, live.HealthURI, live.HealthInterval, live.HealthTimeout
	next.FailDuration, next.MaxFails, next.Compress = live.FailDuration, live.MaxFails, live.Compress
	next.Maintenance, next.NoErrorPages = live.Maintenance, live.NoErrorPages
	// Exemptions may only end.
	for _, f := range [][2]*bool{{&live.NoLog, &next.NoLog}, {&live.NoCrowdSec, &next.NoCrowdSec}, {&live.NoFirewall, &next.NoFirewall}, {&live.UpstreamInsecure, &next.UpstreamInsecure}} {
		if *f[0] {
			*f[1] = true
		}
	}
	if live.SecurityHeaders == "" || live.SecurityHeaders == "standard" && next.SecurityHeaders == "strict" {
		next.SecurityHeaders = live.SecurityHeaders
	}
	if live.RateLimit == nil {
		next.RateLimit = nil
	}
	if !keepsWAF(live.WAF, next.WAF) {
		return false
	}
	next.WAF = live.WAF
	return sameJSONValue(live, next)
}

func keepsWAF(live, next *sites.WAF) bool {
	if live == nil || !live.Enabled {
		return true
	}
	if next == nil || !next.Enabled {
		return false
	}
	a, b := *live, *next
	if a.Mode == "detect" {
		b.Mode = a.Mode
	}
	if max(b.Paranoia, 1) >= max(a.Paranoia, 1) {
		b.Paranoia = a.Paranoia
	}
	threshold := func(n int) int {
		if n == 0 {
			return 5 // the CRS default
		}
		return n
	}
	if threshold(b.Threshold) <= threshold(a.Threshold) {
		b.Threshold = a.Threshold
	}
	for _, x := range b.PathExcludes {
		if !slices.ContainsFunc(a.PathExcludes, func(y sites.WAFPathExclude) bool { return sameJSONValue(x, y) }) && !narrowExclude(x) {
			return false
		}
	}
	b.PathExcludes = a.PathExcludes // fewer exceptions are stricter
	return sameJSONValue(a, b)
}

// narrowExclude is an exception against a false alarm: a few detection rules
// below one path, not the rules that do the blocking.
func narrowExclude(x sites.WAFPathExclude) bool {
	if len(strings.Trim(x.Path, "/*")) == 0 || len(x.IDs) == 0 || len(x.IDs) > 5 {
		return false
	}
	for _, id := range x.IDs {
		if id < 911000 || id >= 980000 || id/1000 == 949 || id/1000 == 959 {
			return false
		}
	}
	return true
}
