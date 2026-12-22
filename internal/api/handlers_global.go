package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"caddyevolved/internal/config"
	"caddyevolved/internal/events"
	"caddyevolved/internal/plugins"
	"caddyevolved/internal/secrets"
	"caddyevolved/internal/sites"
)

// Host-wide options (real client IPs, DynDNS, CrowdSec, Tailscale, cache) are
// stored in /etc/caddyevolved/global.json and rendered into the snippet the
// main Caddyfile imports in its global block (sites/global.go).

func (s *Server) globalFile() string { return filepath.Join(s.Paths.Etc, "global.json") }

func (s *Server) loadGlobal() sites.Global {
	var g sites.Global
	if data, err := os.ReadFile(s.globalFile()); err == nil {
		_ = json.Unmarshal(data, &g)
	}
	g.Normalize()
	return g
}

// caps asks the running caddy which optional modules it has.
func (s *Server) caps() sites.Caps {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	names, err := s.Caddy.ModuleNames(ctx, false)
	mods := map[string]bool{}
	if err == nil {
		for _, n := range names {
			mods[n] = true
		}
	}
	c := sites.CapsFromModules(mods)
	if v, err := s.Caddy.Version(ctx); err == nil {
		c.DailyRoll = sites.HasDailyRoll(v)
		c.Wildcard = sites.ReusesWildcard(v)
	}
	return c
}

// resyncSites re-renders everything after a change outside the site list,
// e.g. a new binary with other modules.
func (s *Server) resyncSites(ctx context.Context, summary string) {
	s.Sites.SetOptions(s.siteOptions())
	if !s.Sites.NeedsSync() {
		return
	}
	var reloaded bool
	err := s.Sites.Sync(ctx, s.siteCommit(&reloaded))
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "sites-sync", OK: err == nil, Summary: summary, Error: errText(err)})
}

type dnsChoice struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Ready bool   `json:"ready"`
}

func (s *Server) handleGlobalGet(w http.ResponseWriter, r *http.Request) {
	st, _ := config.LoadState(s.Paths.StateFile)
	var dns []dnsChoice
	for _, p := range s.pluginStates(r.Context(), st) {
		if p.Category == plugins.CatDNS && p.Detected {
			dns = append(dns, dnsChoice{ID: p.ID, Name: p.Name, Ready: !hasMissing(p)})
		}
	}
	if dns == nil {
		dns = []dnsChoice{}
	}
	g := s.loadGlobal()
	g.Normalize() // old files still carry realIp.cloudflare
	writeJSON(w, http.StatusOK, map[string]any{
		"global": g, "caps": s.Sites.Options().Caps, "dnsProviders": dns, "file": s.Sites.GlobalFile(),
		"proxyProviders": s.proxyInfo(), "wildcardSuggestions": s.wildcardSuggestions(g),
	})
}

func (s *Server) wildcardSuggestions(g sites.Global) []string {
	list, _ := s.Sites.List()
	return nonNil(sites.SuggestWildcards(list, g.Wildcards))
}

func hasMissing(p PluginState) bool {
	for _, v := range p.CredentialState {
		if v == "missing" {
			return true
		}
	}
	return false
}

// handleGlobalSave stores the options and applies them through the
// validate-and-reload transaction; a rejected config restores the old file.
func (s *Server) handleGlobalSave(w http.ResponseWriter, r *http.Request) {
	var g sites.Global
	if err := decode(r, &g); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	// The firewall has its own page and endpoint; this form does not send it.
	g.Firewall = s.loadGlobal().Firewall
	g.Normalize()
	reloaded, err := s.saveGlobal(r.Context(), g, "Globale Optionen geändert")
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"global": g, "reloaded": reloaded, "caps": s.Sites.Options().Caps})
}

// applyGlobal stores validated options and applies them through the
// validate-and-reload transaction; a rejected config restores the old file.
func (s *Server) applyGlobal(ctx context.Context, g sites.Global, summary string) (bool, error) {
	prev, _ := os.ReadFile(s.globalFile())
	data, _ := json.MarshalIndent(g, "", "  ")
	if err := os.WriteFile(s.globalFile(), data, 0o644); err != nil {
		return false, err
	}
	s.Sites.SetOptions(s.siteOptions())
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var reloaded bool
	if err := s.Sites.Sync(ctx, s.siteCommit(&reloaded)); err != nil {
		if prev != nil {
			_ = os.WriteFile(s.globalFile(), prev, 0o644)
		} else {
			_ = os.Remove(s.globalFile())
		}
		s.Sites.SetOptions(s.siteOptions())
		return false, err
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "global", OK: true, Summary: summary})
	s.recordGlobalChange(ctx, prev, g)
	return reloaded, nil
}

// missingCredentials names the keys a switched-on feature needs but the env
// file lacks. Caddy would refuse the config anyway, only in its own words.
func (s *Server) missingCredentials(g sites.Global) []string {
	env, err := secrets.New(s.Paths.EnvFile).Read()
	if err != nil {
		env = map[string]string{}
	}
	var out []string
	need := func(on bool, key, what string) {
		if on && env[key] == "" {
			out = append(out, what)
		}
	}
	for _, wc := range g.Wildcards {
		if e, ok := plugins.ByID(wc.Provider); ok {
			for _, v := range e.Env {
				need(v.Required, v.Name, "Wildcard-Zertifikat für "+wc.Domain+": "+e.Name+" braucht noch „"+firstNonEmptyStr(v.Label, v.Name)+"“ – in der Karte des DNS-Anbieters speichern")
			}
		}
	}
	need(g.CrowdSec.Enabled, "CROWDSEC_API_KEY", "CrowdSec: zuerst den Bouncer-API-Key in der CrowdSec-Karte speichern")
	need(g.Tailscale.Enabled, "TS_AUTHKEY", "Tailscale: zuerst den Auth-Key in der Tailscale-Karte speichern")
	if g.DynDNS.Enabled {
		if e, ok := plugins.ByID(g.DynDNS.Provider); ok {
			for _, v := range e.Env {
				need(v.Required, v.Name, "DynDNS: "+e.Name+" braucht noch „"+firstNonEmptyStr(v.Label, v.Name)+"“ – in der Karte des DNS-Anbieters speichern")
			}
		}
	}
	return out
}
