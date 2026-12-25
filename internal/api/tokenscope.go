package api

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/events"
	"caddyevolved/internal/ipspec"
)

// Limits of an API token beyond read/write (G4): areas of the API and the
// addresses it may be used from.

// areaPaths maps the first segments of a path to its area. A path that is
// missing here is closed to tokens limited to areas.
var areaPaths = []struct{ prefix, area string }{
	{"/api/status", auth.AreaStatus},
	{"/api/host", auth.AreaStatus},
	{"/api/system", auth.AreaStatus},
	{"/api/health-checks", auth.AreaStatus},
	{"/api/diagnostics/findings", auth.AreaStatus},
	{"/api/diagnostics/history", auth.AreaStatus},
	{"/api/diagnostics/preview", auth.AreaSites},
	{"/api/backends", auth.AreaStatus},
	{"/api/nav", auth.AreaStatus},
	{"/api/tools", auth.AreaStatus},

	{"/api/sites", auth.AreaSites},
	{"/api/access-lists", auth.AreaSites},
	{"/api/certificates", auth.AreaSites},
	{"/api/import", auth.AreaSites},
	{"/api/history", auth.AreaSites},
	{"/api/docker", auth.AreaSites},
	{"/api/apps", auth.AreaSites},
	{"/api/guests", auth.AreaSites},
	{"/api/uptime", auth.AreaSites},
	{"/api/domains", auth.AreaSites},

	{"/api/firewall", auth.AreaFirewall},
	{"/api/protect", auth.AreaFirewall},
	{"/api/crowdsec", auth.AreaFirewall},
	{"/api/ipspec", auth.AreaFirewall},

	{"/api/analytics", auth.AreaAnalytics},
	{"/api/stream", auth.AreaAnalytics},
	{"/api/stats", auth.AreaAnalytics},
	{"/api/logs", auth.AreaAnalytics},
	{"/api/events", auth.AreaAnalytics},
	{"/api/audit", auth.AreaAnalytics},

	{"/metrics", auth.AreaMetrics},

	{"/api/plugins", auth.AreaBuild},
	{"/api/build", auth.AreaBuild},
	{"/api/builds", auth.AreaBuild},
	{"/api/update", auth.AreaBuild},

	{"/api/global", auth.AreaSystem},
	{"/api/caddyfile", auth.AreaSystem},
	{"/api/logging", auth.AreaSystem},
	{"/api/service", auth.AreaSystem},
	{"/api/state", auth.AreaSystem},
	{"/api/install", auth.AreaSystem},
	{"/api/presets", auth.AreaSystem},
	{"/api/cloudflare", auth.AreaSystem},
	{"/api/alerts", auth.AreaSystem},
	{"/api/observability", auth.AreaSystem},
	{"/api/homeassistant", auth.AreaSystem},
	{"/api/backups", auth.AreaSystem},
	{"/api/webhooks", auth.AreaSystem},
	{"/api/instances", auth.AreaSystem},
	{"/api/push", auth.AreaSystem},
	{"/api/restore", auth.AreaSystem},
	{"/api/agent", auth.AreaSystem},
	{"/api/mcp", auth.AreaSystem},
}

func areaOf(path string) string {
	for _, a := range areaPaths {
		if path == a.prefix || strings.HasPrefix(path, a.prefix+"/") {
			return a.area
		}
	}
	return ""
}

// areaAllowed: a token without areas may use everything its scope permits.
func areaAllowed(areas []string, area string) bool {
	return len(areas) == 0 || (area != "" && slices.Contains(areas, area))
}

// toolArea is the area of the route behind a tool, found with sample
// arguments (tools only build a path from them).
func toolArea(t mcpTool) string {
	for _, action := range []string{"block", "reload"} {
		_, path, _, err := t.Request(map[string]any{"id": "x", "name": "x", "ip": "192.0.2.1", "action": action, "app": "x", "minutes": float64(1), "reason": "x"})
		if err == nil {
			path, _, _ = strings.Cut(path, "?")
			return areaOf(path)
		}
	}
	return ""
}

// clientHops lists every address a request claims to have passed: the peer,
// or behind our own caddy the whole X-Forwarded-For chain.
func clientHops(r *http.Request) []string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	fwd := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if fwd == "" || !(isLoopback(host) || sameMachine(r, host)) {
		return []string{host}
	}
	var hops []string
	for _, h := range strings.Split(fwd, ",") {
		hops = append(hops, strings.TrimSpace(h))
	}
	return hops
}

// tokenIPAllowed wants every hop inside the list: the real visitor is one of
// them, so a forged X-Forwarded-For entry cannot help. This machine itself
// counts as lan, private and server.
func tokenIPAllowed(list, hops []string, env ipspec.Env) bool {
	if len(list) == 0 {
		return true
	}
	if len(hops) == 0 {
		return false
	}
	nets := ipspec.Prefixes(list, env)
	local := slices.ContainsFunc(list, func(e string) bool {
		return e == ipspec.LAN || e == ipspec.Private || e == ipspec.Server
	})
	for _, h := range hops {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return false
		}
		if local && a.Unmap().IsLoopback() {
			continue
		}
		if !ipspec.Contains(nets, h) {
			return false
		}
	}
	return true
}

// resolveToken validates an API token including its address limit. A valid
// token from a forbidden address is worth a record (it may have leaked), at
// most every ten minutes per token.
func (s *Server) resolveToken(r *http.Request, plain string) (Session, bool) {
	ip := clientIP(r)
	t, err := s.Auth.ValidateToken(plain, ip, func(t auth.APIToken) bool {
		return tokenIPAllowed(t.IPs, clientHops(r), s.NeverBan.Env())
	})
	if err == auth.ErrTokenAddress {
		now := time.Now()
		if last, ok := s.tokenRefused.Load(t.ID); !ok || now.Sub(last.(time.Time)) > 10*time.Minute {
			s.tokenRefused.Store(t.ID, now)
			s.Events.Record(events.Event{Kind: events.KindAuth, Step: "token", OK: false,
				Summary: "API-Token " + t.Name + " von nicht erlaubter Adresse benutzt", Meta: map[string]any{"remote": ip}})
		}
	}
	if err != nil {
		return Session{}, false
	}
	return Session{ID: t.ID, Remote: ip, Bearer: true, Token: t.Name, Scope: t.Scope, Areas: t.Areas}, true
}

// tokenAreaOK refuses a limited token outside its areas.
func tokenAreaOK(w http.ResponseWriter, r *http.Request, sess Session) bool {
	if sess.Token == "" || areaAllowed(sess.Areas, areaOf(r.URL.Path)) {
		return true
	}
	writeErr(w, http.StatusForbidden, "token_area", "Dieses API-Token darf hier nichts: erlaubt sind nur "+strings.Join(sess.Areas, ", "))
	return false
}
