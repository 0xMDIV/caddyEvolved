package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/buildinfo"
	"caddyevolved/internal/certs"
	"caddyevolved/internal/config"
)

// caddyEvolved's own Prometheus endpoint (D14). It needs an API token
// (Authorization: Bearer …), like the rest of the API. Counters start at
// zero with the daemon; Prometheus' rate() copes with that.

type counterVec struct {
	mu sync.Mutex
	v  map[string]float64
}

func (c *counterVec) add(labels string, n float64) {
	c.mu.Lock()
	if c.v == nil {
		c.v = map[string]float64{}
	}
	c.v[labels] += n
	c.mu.Unlock()
}

func (c *counterVec) snapshot() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]float64, len(c.v))
	for k, v := range c.v {
		out[k] = v
	}
	return out
}

type promMetrics struct {
	requests  counterVec // site, class
	blocked   counterVec // reason, site
	countries counterVec // country
}

// observe counts one access log entry.
func (p *promMetrics) observe(e accesslog.Entry) {
	host := strings.ToLower(e.Host)
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	class := "other"
	if e.Status >= 100 && e.Status < 600 {
		class = fmt.Sprintf("%dxx", e.Status/100)
	}
	p.requests.add(labels("site", host, "class", class), 1)
	if e.Block != "" {
		p.blocked.add(labels("reason", e.Block, "site", host), 1)
		c := e.Country
		if c == "" {
			c = "unknown"
		}
		p.countries.add(labels("country", c), 1)
	}
}

func labels(kv ...string) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(kv[i+1])
		parts = append(parts, kv[i]+`="`+v+`"`)
	}
	return strings.Join(parts, ",")
}

// promWriter writes the text exposition format.
type promWriter struct {
	b    strings.Builder
	seen map[string]bool
}

func (w *promWriter) head(name, typ, help string) {
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	if w.seen[name] {
		return
	}
	w.seen[name] = true
	fmt.Fprintf(&w.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func (w *promWriter) sample(name, lbl string, v float64) {
	if lbl == "" {
		fmt.Fprintf(&w.b, "%s %g\n", name, v)
		return
	}
	fmt.Fprintf(&w.b, "%s{%s} %g\n", name, lbl, v)
}

func (w *promWriter) vec(name, typ, help string, m map[string]float64) {
	w.head(name, typ, help)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w.sample(name, k, m[k])
	}
}

// wafGroups names the CRS rule files by their id prefix.
var wafGroups = map[string]string{
	"911": "method", "913": "scanner", "920": "protocol", "921": "protocol-attack", "922": "multipart",
	"930": "lfi", "931": "rfi", "932": "rce", "933": "php", "934": "generic", "941": "xss",
	"942": "sqli", "943": "session-fixation", "944": "java",
}

func wafGroup(id string) string {
	if len(id) >= 3 {
		if g, ok := wafGroups[id[:3]]; ok {
			return g
		}
	}
	return ""
}

func (s *Server) renderMetrics() string {
	var w promWriter
	w.head("cev_build_info", "gauge", "caddyEvolved and caddy version.")
	w.sample("cev_build_info", labels("version", buildinfo.Version, "caddy", s.caddyVersionCached()), 1)

	w.vec("cev_requests_total", "counter", "Requests by site and status class (from the access log).", s.metrics.requests.snapshot())
	w.vec("cev_blocked_total", "counter", "Refused requests by reason and site.", s.metrics.blocked.snapshot())
	w.vec("cev_blocked_country_total", "counter", "Refused requests by visitor country.", s.metrics.countries.snapshot())

	if list, err := s.Sites.List(); err == nil {
		scores := map[string]float64{}
		for id, g := range s.siteGrades(list) {
			scores[labels("site", id)] = float64(g.Points)
		}
		w.vec("cev_site_security_score", "gauge", "Security score of each site, 0 to 100.", scores)
	}

	bans := 0
	if s.Bans != nil {
		bans = len(s.Bans.Active())
	}
	w.head("cev_autoban_active", "gauge", "Currently banned addresses.")
	w.sample("cev_autoban_active", "", float64(bans))

	// WAF matches of the last hour by CRS group (from Coraza's log).
	waf := map[string]float64{}
	since := time.Now().Add(-time.Hour)
	for _, ev := range wafEvents(s.wafLog(), 5000) {
		if ev.TS.Before(since) {
			continue
		}
		groups := map[string]bool{}
		for _, r := range ev.Rules {
			if g := wafGroup(fmt.Sprint(r.ID)); g != "" {
				groups[g] = true
			}
		}
		for g := range groups {
			waf[labels("group", g, "blocked", fmt.Sprint(ev.Blocked))]++
		}
	}
	w.vec("cev_waf_matches_last_hour", "gauge", "WAF matches in the last hour by CRS rule group.", waf)

	g := s.loadGlobal()
	lists := map[string]float64{}
	last := map[string]float64{}
	errs := map[string]float64{}
	if g.Firewall.Enabled {
		stat := blocklists.Stat(s.listDir(), g.Firewall.Lists)
		loaded := blocklists.Load(s.listDir(), g.Firewall.Lists)
		for _, id := range g.Firewall.Lists {
			l := labels("list", id)
			lists[l] = float64(len(loaded[id]))
			if age := blocklists.Age(s.listDir(), id); age < 1<<62 {
				last[l] = float64(time.Now().Add(-age).Unix())
			}
			e := 0.0
			if stat[id].Error != "" {
				e = 1
			}
			errs[l] = e
		}
	}
	w.vec("cev_blocklist_entries", "gauge", "Entries of each active block list.", lists)
	w.vec("cev_blocklist_last_success_timestamp_seconds", "gauge", "When each block list was last stored.", last)
	w.vec("cev_blocklist_error", "gauge", "1 when the last download of a block list was refused.", errs)

	certExp := map[string]float64{}
	if list, err := certs.List(s.Paths.CaddyStorage); err == nil {
		for _, c := range list {
			certExp[labels("name", c.Name, "source", c.Source)] = float64(c.NotAfter.Unix())
		}
	}
	w.vec("cev_certificate_expiry_timestamp_seconds", "gauge", "Expiry of each stored certificate.", certExp)

	up := map[string]float64{}
	for _, b := range s.Backends.List() {
		for _, u := range b.Upstreams {
			v := 0.0
			if u.Up {
				v = 1
			}
			up[labels("site", b.Site, "upstream", u.Address)] = v
		}
	}
	w.vec("cev_backend_up", "gauge", "1 when caddyEvolved reaches the backend.", up)
	return w.b.String()
}

// caddyVersionCached is the installed caddy version from the state file.
func (s *Server) caddyVersionCached() string {
	if st, err := config.LoadState(s.Paths.StateFile); err == nil {
		return st.CaddyVersion
	}
	return ""
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write([]byte(s.renderMetrics()))
}
