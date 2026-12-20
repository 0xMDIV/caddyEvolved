package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/cloudflare"
	"caddyevolved/internal/events"
)

// Cloudflare extras (D18): all optional, all on top of the provider-
// neutral base.

// cfSiteStatus is one site that uses Cloudflare.
type cfSiteStatus struct {
	Site     string   `json:"site"`
	Domains  []string `json:"domains"`
	Zone     string   `json:"zone,omitempty"`
	Proxied  bool     `json:"proxied"`
	AOP      string   `json:"aop,omitempty"`     // site: cloudflare-global | custom | ""
	ZoneAOP  string   `json:"zoneAop,omitempty"` // zone setting tls_client_auth: on | off | ""
	EdgeOnly bool     `json:"edgeOnly"`
	Warnings []string `json:"warnings,omitempty"`
}

func (s *Server) handleCloudflareStatus(w http.ResponseWriter, r *http.Request) {
	c, source := s.cloudflareConfig()
	list, _ := s.Sites.List()
	g := s.loadGlobal()
	out := map[string]any{"configured": source != ""}
	ranges := blocklists.ProxyRanges(s.proxyDir(), "cloudflare")
	out["ranges"] = len(ranges)
	out["realIp"] = g.RealIP.Has("cloudflare")
	var zones []cloudflare.Zone
	var zerr error
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if source != "" {
		zones, zerr = s.cloudflareClient(c).Zones(ctx)
		if zerr != nil {
			out["tokenError"] = errText(zerr)
		}
	}
	zoneAOP := map[string]string{}
	var rows []cfSiteStatus
	for _, st := range list {
		if st.Cloudflare == nil && (st.ClientAuth == nil || st.ClientAuth.Mode != "cloudflare-global") {
			continue
		}
		row := cfSiteStatus{Site: st.ID, Domains: st.Domains, Proxied: st.Cloudflare != nil && st.Cloudflare.Proxied}
		if st.ClientAuth != nil {
			row.AOP = st.ClientAuth.Mode
		}
		eo := st.EdgeOnly
		row.EdgeOnly = (eo != nil && eo.Enabled) || (eo == nil && g.EdgeOnly.Enabled)
		if len(st.Domains) > 0 && zerr == nil && source != "" {
			if z, ok := cloudflare.ZoneFor(zones, cloudflare.HostName(st.Domains[0])); ok {
				row.Zone = z.Name
				if _, done := zoneAOP[z.ID]; !done {
					v, err := s.cloudflareClient(c).ZoneSetting(ctx, z.ID, "tls_client_auth")
					if err != nil {
						v = ""
					}
					zoneAOP[z.ID] = v
				}
				row.ZoneAOP = zoneAOP[z.ID]
			}
		}
		if row.Proxied && row.AOP == "" && !row.EdgeOnly {
			row.Warnings = append(row.Warnings, "läuft über Cloudflare, ist aber auch direkt über die öffentliche IP erreichbar – „Nur über Edge“ oder Authenticated Origin Pulls einschalten")
		}
		if row.AOP != "" && row.ZoneAOP == "off" {
			row.Warnings = append(row.Warnings, "Client-Zertifikat verlangt, aber Authenticated Origin Pulls ist in der Cloudflare-Zone aus – die Site ist so über Cloudflare nicht erreichbar")
		}
		if row.Proxied && !g.RealIP.Has("cloudflare") {
			row.Warnings = append(row.Warnings, "Cloudflare ist unter „Echte Besucher-IPs“ nicht angehakt – Logs und Sperren sehen Cloudflares Adressen")
		}
		rows = append(rows, row)
	}
	if rows == nil {
		rows = []cfSiteStatus{}
	}
	out["sites"] = rows
	writeJSON(w, http.StatusOK, out)
}

// handleCloudflarePurge empties Cloudflare's cache for a site's hostnames.
func (s *Server) handleCloudflarePurge(w http.ResponseWriter, r *http.Request) {
	st, err := s.Sites.Get(r.PathValue("id"))
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	c, source := s.cloudflareConfig()
	if source == "" {
		writeErr(w, http.StatusBadRequest, "cf_unconfigured", "Kein Cloudflare-API-Token eingerichtet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cl := s.cloudflareClient(c)
	zones, err := cl.Zones(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "cf_failed", errText(err))
		return
	}
	byZone := map[string][]string{}
	for _, d := range st.Domains {
		h := cloudflare.HostName(d)
		if z, ok := cloudflare.ZoneFor(zones, h); ok && h != "" && !strings.HasPrefix(h, "*") {
			byZone[z.ID] = append(byZone[z.ID], h)
		}
	}
	if len(byZone) == 0 {
		writeErr(w, http.StatusBadRequest, "cf_no_zone", "Keine Domain dieser Site liegt in einer Cloudflare-Zone des Tokens")
		return
	}
	var purged []string
	for zid, hosts := range byZone {
		if err := cl.PurgeHosts(ctx, zid, hosts); err != nil {
			writeErr(w, http.StatusBadGateway, "cf_failed", "Cache leeren abgelehnt: "+errText(err)+" (Token braucht die Berechtigung „Cache Purge“)")
			return
		}
		purged = append(purged, hosts...)
	}
	s.Events.Record(events.Event{Kind: events.KindProxy, Step: "cloudflare-purge", OK: true, Summary: "Cloudflare-Cache geleert: " + strings.Join(purged, ", "), Meta: map[string]any{"site": st.ID}})
	writeJSON(w, http.StatusOK, map[string]any{"purged": purged})
}
