package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"caddyevolved/internal/autoban"
	"caddyevolved/internal/sites"
)

// The auto-ban (internal/autoban) watches the access log and keeps a list
// of banned addresses; here it is wired to the firewall file.

// autobanActive hands the current rules to the store and returns the bans
// to render. Never banned: the allowlist, trusted proxies and Cloudflare,
// whose addresses stand for every visitor behind it when the real-IP
// setting is missing.
func (s *Server) autobanActive(g sites.Global) []string {
	if s.Bans == nil {
		return nil
	}
	exempt := append([]string{}, g.Firewall.Allow...)
	exempt = append(exempt, g.RealIP.Proxies...)
	exempt = append(exempt, sites.CloudflareRanges...)
	exempt = append(exempt, s.proxyExempt(g)...)
	s.Bans.Configure(g.Firewall, exempt)
	return s.Bans.Active()
}

// autobanLoop applies new and expired bans. Bans are collected for a few
// seconds, so a scanner burst costs one reload, not one per request.
func (s *Server) autobanLoop(ctx context.Context) {
	if s.Bans == nil {
		return
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.Bans.Sweep()
		changed, added := s.Bans.TakeChanges()
		if !changed {
			continue
		}
		summary := "Auto-Bann: abgelaufene Sperren aufgehoben"
		if len(added) > 0 {
			summary = "Auto-Bann: " + strings.Join(added[:min(len(added), 5)], ", ")
			if len(added) > 5 {
				summary += fmt.Sprintf(" und %d weitere", len(added)-5)
			}
			summary += " gesperrt"
		}
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		_ = s.resyncSites(rctx, summary)
		cancel()
	}
}

// handleAutobanClear lifts every ban.
func (s *Server) handleAutobanClear(w http.ResponseWriter, r *http.Request) {
	n := s.Bans.Clear()
	s.Bans.TakeChanges()
	if resyncFailed(w, s.resyncSites(r.Context(), fmt.Sprintf("Auto-Bann: alle %d Sperren aufgehoben", n))) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": n})
}

// handleBanTemp bans one address for a limited time (1 h – 30 days).
func (s *Server) handleBanTemp(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IP     string `json:"ip"`
		Hours  int    `json:"hours"`
		Reason string `json:"reason"`
		// Shared: the ban comes from another instance and is not passed on.
		Shared bool `json:"shared"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if in.Hours < 1 || in.Hours > 720 {
		writeErr(w, http.StatusBadRequest, "invalid", "Dauer: 1 bis 720 Stunden")
		return
	}
	reason := "manual"
	if r.Header.Get("X-CaddyEvolved-Via") == "agent" {
		reason = "agent"
	}
	if in.Shared {
		reason = reasonShared
	}
	key, err := s.Bans.BanFor(strings.TrimSpace(in.IP), reason, strings.TrimSpace(in.Reason), time.Duration(in.Hours)*time.Hour)
	switch {
	case errors.Is(err, autoban.ErrOff), errors.Is(err, autoban.ErrRefused), errors.Is(err, autoban.ErrExempt):
		writeErr(w, http.StatusConflict, "refused", errText(err))
		return
	case err != nil:
		writeErr(w, http.StatusBadRequest, "invalid", errText(err))
		return
	}
	s.Bans.TakeChanges()
	if resyncFailed(w, s.resyncSites(r.Context(), fmt.Sprintf("Befristete Sperre: %s für %d h", key, in.Hours))) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"banned": key, "hours": in.Hours})
}
