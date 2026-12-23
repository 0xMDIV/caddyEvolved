package api

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"caddyevolved/i18n"
	"caddyevolved/internal/sites"
	"caddyevolved/internal/uptime"
)

// scheduleLoop rewrites the sites when a time window opens or closes (I4).
func (s *Server) scheduleLoop(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	last := ""
	var retry time.Time
	for {
		if now := time.Now(); now.After(retry) {
			if state := s.scheduleState(now); state != last {
				_ = s.resyncSites(ctx, "Zeitfenster: Sites geöffnet oder geschlossen")
				if s.Sites.NeedsSync() {
					retry = now.Add(time.Minute) // refused, see the event
				} else {
					last = state
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// scheduleState names every site with a schedule and whether it is open.
func (s *Server) scheduleState(now time.Time) string {
	list, _ := s.Sites.List()
	var b strings.Builder
	for _, x := range list {
		if x.Schedule != nil && x.Enabled {
			fmt.Fprintf(&b, "%s=%v ", x.ID, x.Schedule.Open(now))
		}
	}
	return b.String()
}

// closedSites maps sites their schedule keeps shut to the next opening.
func closedSites(list []sites.Site, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, x := range list {
		if x.Enabled && x.Schedule != nil && !x.Schedule.Open(now) {
			out[x.ID] = x.Schedule.NextOpen(now)
		}
	}
	return out
}

// recordUptime feeds the history with the current backend states (I5).
func (s *Server) recordUptime(list []sites.Site, now time.Time) {
	states := map[string]BackendState{}
	for _, b := range s.Backends.List() {
		states[b.Site] = b
	}
	for _, x := range list {
		b, ok := states[x.ID]
		if !ok || x.Staging != nil || b.State == "unknown" || x.Maintenance != nil && x.Maintenance.Enabled {
			s.uptime.Pause(x.ID, now)
			continue
		}
		var reasons []string
		for _, u := range b.Upstreams {
			if !u.Up {
				reasons = append(reasons, u.Address+": "+u.Error)
			}
		}
		s.uptime.Observe(x.ID, b.State == "down", strings.Join(reasons, "; "), now, 3*backendInterval)
	}
}

func (s *Server) handleUptime(w http.ResponseWriter, r *http.Request) {
	list, err := s.Sites.List()
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	out, now := map[string]uptime.Report{}, time.Now()
	for _, x := range list {
		if x.Mode == sites.ModeProxy && x.Staging == nil {
			out[x.ID] = s.uptime.Get(x.ID, now)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": out})
}

// handleStatusPage writes the public page of a status site. It names only
// what the operator chose: no hosts, no addresses, no error texts.
func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip == nil || !(ip.IsLoopback() || host == s.Bind) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	site, err := s.Sites.Get(r.URL.Query().Get("site"))
	if err != nil || site.Mode != sites.ModeStatus || !site.Enabled || site.Status == nil {
		http.NotFound(w, r)
		return
	}
	list, _ := s.Sites.List()
	lang := i18n.Default.Match(r.Header.Get("Accept-Language"))
	t := func(key string, p map[string]any) string {
		return html.EscapeString(i18n.T(lang, "statuspage."+key, p))
	}
	now := time.Now()
	stamp := func(x time.Time) string {
		format := "2006-01-02 15:04 MST"
		if lang == "de" {
			format = "02.01.2006 15:04 MST"
		}
		return x.Local().Format(format)
	}
	percent := func(p *float64) string {
		if p == nil {
			return "–"
		}
		out := fmt.Sprintf("%.2f", *p)
		if *p < 100 && out == "100.00" {
			out = "99.99"
		}
		if lang == "de" {
			out = strings.Replace(out, ".", ",", 1)
		}
		return out + " %"
	}
	type incident struct {
		name string
		uptime.Incident
	}
	var incidents []incident
	var rows strings.Builder
	down, up := 0, 0
	for _, e := range site.Status.Entries {
		rep := s.uptime.Get(e.Site, now)
		state, class := "unknown", "u"
		i := slices.IndexFunc(list, func(x sites.Site) bool { return x.ID == e.Site })
		switch {
		case i >= 0 && list[i].Maintenance != nil && list[i].Maintenance.Enabled:
			state = "maintenance"
		case i < 0 || !list[i].Enabled || !rep.Known:
		case rep.Down:
			state, class = "down", "d"
			down++
		default:
			state, class = "up", "o"
			up++
		}
		fmt.Fprintf(&rows, "<section><h2>%s <b class=%s>%s</b></h2><div class=bar>", html.EscapeString(e.Name), class, t(state, nil))
		for d, p := range rep.Days {
			c := "u"
			switch {
			case p == nil:
			case *p >= 99.9:
				c = "o"
			case *p >= 95:
				c = "w"
			default:
				c = "d"
			}
			fmt.Fprintf(&rows, "<i class=%s title='%s: %s'></i>", c, now.AddDate(0, 0, d-89).Format("2006-01-02"), percent(p))
		}
		fmt.Fprintf(&rows, "</div><p>%s: %s · %s: %s · %s: %s</p></section>", t("day", nil), percent(rep.Day), t("week", nil), percent(rep.Week), t("quarter", nil), percent(rep.Quarter))
		for _, x := range rep.Incidents {
			incidents = append(incidents, incident{e.Name, x})
		}
	}
	slices.SortFunc(incidents, func(a, b incident) int { return b.Start.Compare(a.Start) })
	var log strings.Builder
	for _, x := range incidents[:min(len(incidents), 50)] {
		when := t("since", map[string]any{"time": stamp(x.Start)})
		if !x.End.IsZero() {
			when = html.EscapeString(stamp(x.Start) + " – " + stamp(x.End) + " (" + x.End.Sub(x.Start).Round(time.Second).String() + ")")
		}
		fmt.Fprintf(&log, "<li>%s: %s</li>", html.EscapeString(x.name), when)
	}
	if log.Len() == 0 {
		log.WriteString("<li>" + t("noIncidents", nil) + "</li>")
	}
	title := site.Status.Title
	if title == "" {
		title = i18n.T(lang, "statuspage.defaultTitle", nil)
	}
	title = html.EscapeString(title)
	summary, class := t("allUp", nil), "o"
	switch {
	case down > 0:
		summary, class = t("someDown", map[string]any{"count": down}), "d"
	case up < len(site.Status.Entries):
		summary, class = t("partly", nil), "u"
	}
	h := w.Header()
	h.Del("Strict-Transport-Security") // the site decides that
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	fmt.Fprintf(w, "<!doctype html><html lang=%s><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta http-equiv=refresh content=60><title>%s</title><style>%s%s</style><main><h1>%s</h1><p class=sum><b class=%s>%s</b></p>%s<h2>%s</h2><ul>%s</ul><p>%s</p></main></html>",
		lang, title, sites.PageCSS, statusCSS, title, class, summary, rows.String(), t("incidents", nil), log.String(), t("updated", map[string]any{"time": stamp(now)}))
}

const statusCSS = "main{max-width:46rem;width:100%;box-sizing:border-box}h2{font-size:1rem;margin:1.5rem 0 .5rem}section h2{display:flex;justify-content:space-between}" +
	".bar{display:flex;gap:2px}.bar i{flex:1;height:1.75rem;border-radius:2px;background:#c9ced6}.bar .o{background:#2da44e}.bar .w{background:#d4a72c}.bar .d{background:#cf222e}" +
	"b.o{color:#1a7f37}b.d{color:#cf222e}b.u{color:#57606a}.sum{font-size:1.1rem}ul{padding-left:1.2rem}" +
	"@media(prefers-color-scheme:dark){.bar i{background:#30363d}b.o{color:#3fb950}b.d{color:#ff7b72}b.u{color:#9aa4af}}"
