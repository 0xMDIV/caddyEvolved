package api

import (
	"bufio"
	"bytes"
	"caddyevolved/internal/accesslog"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"caddyevolved/internal/analytics"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/ipspec"
	"caddyevolved/internal/neverban"

	"caddyevolved/internal/sites"
)

// The firewall (sites/firewall.go) lives in global.json next to the other
// host-wide options but has its own page: rules, public blocklists, geo
// databases and the log of what was refused.

func (s *Server) listDir() string { return filepath.Join(s.Paths.StateDir, "firewall") }

// geoDir must be readable by caddy, which opens the databases itself.
func (s *Server) geoDir() string { return filepath.Join(s.Paths.CaddyData, "geoip") }

func (s *Server) wafLog() string      { return filepath.Join(s.Paths.LogDir, "waf.log") }
func (s *Server) wafAuditLog() string { return filepath.Join(s.Paths.LogDir, "waf-audit.log") }

type geoInfo struct {
	Path    string    `json:"path"`
	Updated time.Time `json:"updated,omitzero"`
}

func geoState(dir, kind string) geoInfo {
	p := blocklists.GeoPath(dir, kind)
	i := geoInfo{Path: p}
	if st, err := os.Stat(p); err == nil {
		i.Updated = st.ModTime().UTC()
	}
	return i
}

type listOut struct {
	blocklists.List
	Entries int       `json:"entries"`
	Updated time.Time `json:"updated,omitzero"`
	// Error is the last failed download; the stored list stays in use.
	Error   string `json:"error,omitempty"`
	Dropped int    `json:"dropped,omitempty"`
}

func (s *Server) handleFirewallGet(w http.ResponseWriter, r *http.Request) {
	caps := s.Sites.Options().Caps
	fw := s.loadGlobal().Firewall
	all := slices.Clone(blocklists.Catalog)
	for _, c := range fw.CustomLists {
		l, _ := fw.ListByID(c.ID)
		all = append(all, l)
	}
	ids := make([]string, len(all))
	for i, l := range all {
		ids[i] = l.ID
	}
	stats := blocklists.Stat(s.listDir(), ids)
	lists := make([]listOut, 0, len(all))
	for _, l := range all {
		st := stats[l.ID]
		lists = append(lists, listOut{List: l, Entries: st.Entries, Updated: st.Updated, Error: st.Error, Dropped: st.Dropped})
	}
	out := map[string]any{
		"firewall": fw,
		"lists":    lists,
		"geo": map[string]geoInfo{
			"country": geoState(s.geoDir(), blocklists.GeoCountry),
			"asn":     geoState(s.geoDir(), blocklists.GeoASN),
		},
		"caps":           map[string]bool{"geo": caps.Geo, "waf": caps.WAF},
		"wafGroups":      sites.WAFGroups,
		"defenderRanges": sites.DefenderRanges,
		"file":           s.Sites.FirewallFile(),
		"yourIp":         clientIP(r),
		"bans":           s.Bans.List(),
		"agentLists":     map[string][]string{"scanner": sites.ScannerAgents, "aiCrawler": sites.AICrawlerAgents},
		"neverBan":       s.NeverBan.Entries(),
		"prevented":      s.NeverBan.PreventedList(),
	}
	banIPs := []string{}
	for _, b := range out["bans"].([]autoban.Ban) {
		banIPs = append(banIPs, b.IP)
	}
	out["ipGeo"] = s.geoFor(banIPs)
	writeJSON(w, http.StatusOK, out)
}

// handleFirewallSave replaces the firewall rules. Lists and databases the
// rules need are fetched first, so the rules work as soon as they are saved.
func (s *Server) handleFirewallSave(w http.ResponseWriter, r *http.Request) {
	// GET answers {"firewall": …}; sent back like that it must not count as
	// empty rules.
	var in struct {
		sites.Firewall
		Wrapped *sites.Firewall `json:"firewall"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	f := in.Firewall
	if in.Wrapped != nil {
		f = *in.Wrapped
	}
	g := s.loadGlobal()
	before := g.Firewall
	g.Firewall = f
	g.Normalize()
	if err := g.Validate(); err != nil {
		s.siteError(w, r, err)
		return
	}
	// A custom list with a new address is downloaded again.
	for _, c := range g.Firewall.CustomLists {
		if old, ok := before.ListByID(c.ID); ok && old.URLs[0] != c.URL {
			blocklists.Remove(s.listDir(), c.ID)
		}
	}
	if err := s.ensureFirewallData(r.Context(), g.Firewall, false); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid_site", "Firewall-Daten fehlen", err.Error())
		return
	}
	reloaded, err := s.applyGlobal(r.Context(), g, "Firewall geändert")
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	for _, c := range before.CustomLists {
		if _, ok := g.Firewall.ListByID(c.ID); !ok {
			blocklists.Remove(s.listDir(), c.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"firewall": g.Firewall, "reloaded": reloaded, "warnings": s.firewallWarnings(g.Firewall)})
}

// firewallWarnings names entries that do not do what they look like:
// blocks on protected addresses and very wide allow entries.
func (s *Server) firewallWarnings(f sites.Firewall) []string {
	out := []string{}
	for _, b := range f.Block {
		if why, ok := s.NeverBan.Check(b); ok {
			out = append(out, fmt.Sprintf("Sperre %s greift nicht für geschützte Adressen (Never-Ban: %s)", b, why))
		}
	}
	for _, a := range f.Allow {
		if w := ipspec.Warning(a); w != "" {
			out = append(out, "Freigabe: "+w)
		}
	}
	return out
}

// handleNeverBan lists the protected networks, why, and prevented bans.
func (s *Server) handleNeverBan(w http.ResponseWriter, r *http.Request) {
	entries := s.NeverBan.Entries()
	if entries == nil {
		entries = []neverban.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "prevented": s.NeverBan.PreventedList(), "env": s.NeverBan.Env()})
}

// handleIPSpecResolve shows what entries in IP notation stand for right now
// (?entry=lan&entry=192.168.10.*).
func (s *Server) handleIPSpecResolve(w http.ResponseWriter, r *http.Request) {
	in := struct{ Entries []string }{r.URL.Query()["entry"]}
	type res struct {
		Input      string   `json:"input"`
		Normalized string   `json:"normalized,omitempty"`
		Nets       []string `json:"nets"`
		Warning    string   `json:"warning,omitempty"`
		Error      string   `json:"error,omitempty"`
		Protected  string   `json:"protected,omitempty"`
	}
	env := s.NeverBan.Env()
	out := []res{}
	for _, e := range in.Entries[:min(len(in.Entries), 500)] {
		x := res{Input: e, Nets: []string{}}
		n, err := ipspec.Normalize(e)
		if err != nil {
			x.Error = err.Error()
		} else {
			x.Normalized = n
			x.Nets = ipspec.Ranges([]string{n}, env)
			x.Warning = ipspec.Warning(n)
			if !ipspec.IsAlias(n) {
				x.Protected, _ = s.NeverBan.Check(n)
			}
		}
		out = append(out, x)
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// handleFirewallListTest downloads a list without saving it, so the
// operator sees before adding it whether the address works.
func (s *Server) handleFirewallListTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL    string `json:"url"`
		Column int    `json:"column"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.URL = strings.TrimSpace(in.URL)
	if !blocklists.ValidURL(in.URL) {
		writeErr(w, http.StatusBadRequest, "bad_request", "Adresse muss mit https:// oder http:// beginnen")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	entries, err := blocklists.FetchColumn(ctx, []string{in.URL}, in.Column)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "download", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": len(entries), "sample": entries[:min(len(entries), 5)], "limited": len(entries) >= blocklists.MaxEntries})
}

// handleFirewallQuick adds one address to the block or allow list, the
// one-click action next to a refused request.
func (s *Server) handleFirewallQuick(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IP     string `json:"ip"`
		Action string `json:"action"` // block | allow | unblock | unban
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.IP = strings.TrimSpace(in.IP)
	if in.Action == "unban" {
		if !s.Bans.Unban(in.IP) {
			writeErr(w, http.StatusNotFound, "not_found", in.IP+" ist nicht automatisch gesperrt")
			return
		}
		s.Bans.TakeChanges()
		if resyncFailed(w, s.resyncSites(r.Context(), "Auto-Bann: "+in.IP+" entsperrt")) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"unbanned": in.IP})
		return
	}
	// A manual decision replaces the automatic one.
	if s.Bans.Unban(in.IP) {
		s.Bans.TakeChanges()
		s.resyncOpen.Store(true) // written below or, if that fails, by the retry
	}
	g := s.loadGlobal()
	f := &g.Firewall
	without := func(l []string) []string {
		return slices.DeleteFunc(slices.Clone(l), func(x string) bool { return x == in.IP })
	}
	switch in.Action {
	case "block":
		if why, refused := s.NeverBan.Refuse(in.IP, "firewall", "manual"); refused {
			writeErrT(w, http.StatusConflict, "neverBan", map[string]any{"ip": in.IP, "why": why})
			return
		}
		f.Allow = without(f.Allow)
		f.Block = append(without(f.Block), in.IP)
		f.Enabled = true
	case "allow":
		f.Block = without(f.Block)
		f.Allow = append(without(f.Allow), in.IP)
		f.Enabled = true
	case "unblock":
		f.Block = without(f.Block)
	default:
		writeErr(w, http.StatusBadRequest, "bad_request", "action: block, allow oder unblock")
		return
	}
	g.Normalize()
	if err := g.Validate(); err != nil {
		s.siteError(w, r, err)
		return
	}
	verb := map[string]string{"block": "gesperrt", "allow": "freigegeben", "unblock": "entsperrt"}[in.Action]
	reloaded, err := s.applyGlobal(r.Context(), g, "Firewall: "+in.IP+" "+verb)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"firewall": g.Firewall, "reloaded": reloaded})
}

// handleFirewallRefresh downloads every list and database in use again.
func (s *Server) handleFirewallRefresh(w http.ResponseWriter, r *http.Request) {
	g := s.loadGlobal()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.ensureFirewallData(ctx, g.Firewall, true); err != nil {
		writeErr(w, http.StatusBadGateway, "download", err.Error())
		return
	}
	if resyncFailed(w, s.resyncSites(ctx, "Firewall-Listen aktualisiert")) {
		return
	}
	s.handleFirewallGet(w, r)
}

// ensureFirewallData fetches what the rules need: missing lists and
// databases always, stale ones when force is set or they are old enough.
// A failed refresh of data already on disk is not an error.
func (s *Server) ensureFirewallData(ctx context.Context, f sites.Firewall, force bool) error {
	_, err := s.refreshFirewallLists(ctx, f, force)
	return err
}

// firewallListIDs are the active lists rendered into the firewall: not
// those that feed CrowdSec, and not those whose copy expired.
func (s *Server) firewallListIDs(f sites.Firewall) []string {
	var out []string
	for _, id := range f.Lists {
		l, ok := f.ListByID(id)
		if ok && (l.ToCrowdSec() || l.Stale(s.listDir())) {
			continue
		}
		out = append(out, id)
	}
	return out
}

// refreshFirewallLists downloads the due lists; changed reports whether
// any stored list was replaced (only then must the sites be rendered).
func (s *Server) refreshFirewallLists(ctx context.Context, f sites.Firewall, force bool) (changed bool, err error) {
	if !f.Enabled {
		return false, nil
	}
	var errs []error
	var got []*blocklists.Downloaded
	due, missing := 0, 0
	for _, id := range f.Lists {
		age := blocklists.Age(s.listDir(), id)
		l, ok := f.ListByID(id)
		if !ok || !force && age < l.Interval() {
			continue
		}
		due++
		d, err := blocklists.Download(ctx, s.listDir(), l)
		if err != nil {
			if age > 1<<61 {
				missing++
				errs = append(errs, err)
			}
			continue
		}
		got = append(got, d)
	}
	// Replace only when the round as a whole worked: if most downloads
	// fail (an outage, a proxy in the way), keep every list as it is.
	if due >= 2 && float64(len(got)) < blocklists.RoundQuorum*float64(due) {
		reason := fmt.Errorf("nur %d von %d Listen geladen – Aktualisierung zurückgehalten, alter Stand bleibt aktiv", len(got), due)
		for _, d := range got {
			d.Hold(reason)
		}
		got = nil
		if missing == 0 {
			errs = append(errs, reason)
		}
	}
	for _, d := range got {
		if _, err := d.Commit(); err != nil {
			errs = append(errs, err)
			continue
		}
		changed = true
		if d.List().ToCrowdSec() {
			if err := s.pushCrowdSecFeed(ctx, d.List(), d.Entries()); err != nil {
				d.Hold(err)
				errs = append(errs, err)
			}
		}
	}
	if err := s.ensureGeoRules(ctx, f.UsesGeo(), f.UsesASN()); err != nil {
		errs = append(errs, err)
	}
	return changed, errors.Join(errs...)
}

// ensureGeoRules makes sure the geo plugin is built and the databases exist.
func (s *Server) ensureGeoRules(ctx context.Context, country, asn bool) error {
	if !country && !asn {
		return nil
	}
	if !s.Sites.Options().Caps.Geo {
		return errors.New("Länder- und Netzregeln brauchen das Plugin „Geo-Blocking (MaxMind)“ – unter Plugins & Build bauen und aktivieren")
	}
	blocklists.FixGeoPerms(s.geoDir())
	var errs []error
	for kind, need := range map[string]bool{blocklists.GeoCountry: country, blocklists.GeoASN: asn} {
		if !need || !blocklists.GeoStale(s.geoDir(), kind) {
			continue
		}
		if _, err := blocklists.UpdateGeo(ctx, s.geoDir(), kind); err != nil && blocklists.GeoPath(s.geoDir(), kind) == "" {
			errs = append(errs, fmt.Errorf("Geo-Datenbank (%s) nicht ladbar: %w", kind, err))
		}
	}
	s.Sites.SetOptions(s.siteOptions())
	return errors.Join(errs...)
}

// firewallLoop keeps lists and databases fresh: lists daily, the geo
// databases when DB-IP publishes the new month.
func (s *Server) firewallLoop(ctx context.Context) {
	// Hourly: feeds may ask for short intervals. Proxy ranges stay at 6 h.
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		g := s.loadGlobal()
		g.Normalize() // old files still carry realIp.cloudflare
		geo := g.Firewall.UsesGeo()
		if acls, err := s.Sites.ListACL(); err == nil {
			for _, a := range acls {
				geo = geo || (a.UsesGeo() && a.GeoDB == "")
			}
		}
		before := s.siteOptions()
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		listsChanged, _ := s.refreshFirewallLists(rctx, g.Firewall, false)
		if s.loadCFMirror().Enabled {
			_, _ = s.syncCFMirror(rctx, false) // pushes only when the entries changed
		}
		_ = s.ensureGeoRules(rctx, geo, g.Firewall.UsesASN())
		proxies := n%6 == 0 && len(g.RealIP.Providers) > 0
		if proxies {
			_ = s.ensureProxyRanges(rctx, g, true)
		}
		// A list that just expired drops out of the rendered firewall too.
		expired := len(blocklists.Load(s.listDir(), s.firewallListIDs(g.Firewall))) != len(before.FirewallLists)
		if after := s.siteOptions(); after.GeoDB != before.GeoDB || after.ASNDB != before.ASNDB || listsChanged || proxies || expired {
			_ = s.resyncSites(rctx, "Firewall-Listen aktualisiert")
		}
		cancel()
	}
}

// ---- refused requests ---------------------------------------------------------

// firewallLogRanges are the periods the firewall log offers.
var firewallLogRanges = map[string]time.Duration{
	"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
	"90d": 90 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "360d": 360 * 24 * time.Hour,
}

// handleFirewallLog lists refused requests of a period (range, default 24h;
// limit, default 200) from the access log, with sums by reason, IP, country
// and network from the same source Analytics uses for that period.
func (s *Server) handleFirewallLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rngKey := q.Get("range")
	if rngKey == "" {
		rngKey = "24h"
	}
	rng, ok := firewallLogRanges[rngKey]
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_range", "range: 24h, 7d, 30d, 90d, 180d oder 360d")
		return
	}
	limit := parseIntDefault(q.Get("limit"), 200, 1, 2000)
	waf := wafEvents(s.wafLog(), 100)
	out := map[string]any{"range": rngKey, "limit": limit, "blocked": []accesslog.Entry{}, "waf": waf}
	var ips []string
	for _, e := range waf {
		ips = append(ips, e.IP)
	}
	res := accesslog.Query(s.Paths.AccessLog, accesslog.Filter{Tag: accesslog.TagBlocked, From: time.Now().Add(-rng)}, limit, 0)
	out["blocked"] = res.Entries
	out["matched"] = res.Matched
	out["partial"] = res.Partial
	for _, b := range res.Entries {
		ips = append(ips, b.IP)
	}
	var top map[string][]analytics.Entry
	if days, long := longRanges[rngKey]; long && s.Stats != nil {
		top = s.dayReport(days, nil).Top
	} else if s.Analytics != nil {
		top = s.Analytics.Query(rng, nil).Top
		if s.Stats != nil {
			// Countries and networks only exist in the day statistics.
			d := s.dayReport(int(rng/(24*time.Hour))+1, nil).Top
			top["blockedCountries"], top["blockedNets"] = d["blockedCountries"], d["blockedNets"]
		}
	}
	if top != nil {
		out["reasons"] = top["blocks"]
		out["ips"] = top["blockedIps"]
		out["countries"] = top["blockedCountries"]
		out["nets"] = top["blockedNets"]
	}
	out["ipGeo"] = s.geoFor(ips)
	writeJSON(w, http.StatusOK, out)
}

// WAFRule is one rule that matched.
type WAFRule struct {
	ID       int    `json:"id"`
	Msg      string `json:"msg"`
	Severity string `json:"severity,omitempty"`
	Data     string `json:"data,omitempty"`
	// Field and Value say where the rule matched, e.g. ARGS:id and the
	// value of that parameter, when Coraza names them.
	Field string `json:"field,omitempty"`
	Value string `json:"value,omitempty"`
}

// reMatched reads Coraza's "Matched Data: X found within FIELD: VALUE".
var reMatched = regexp.MustCompile(`^Matched Data: (.*?) found within ([A-Z_]+(?::[^:]+)?): (.*)$`)

// matchedField splits the data of a rule match into field and value.
func matchedField(data string) (field, value string) {
	data = strings.ReplaceAll(data, `\"`, `"`)
	if m := reMatched.FindStringSubmatch(data); m != nil {
		return m[2], m[3]
	}
	return "", ""
}

// WAFEvent groups the matches of one request.
type WAFEvent struct {
	TS      time.Time `json:"ts"`
	ID      string    `json:"id"`
	Host    string    `json:"host"`
	URI     string    `json:"uri"`
	IP      string    `json:"ip"`
	Blocked bool      `json:"blocked"`
	Rules   []WAFRule `json:"rules"`
}

var reWAFField = regexp.MustCompile(`\[(\w+) "((?:[^"\\]|\\.)*)"\]`)

// wafEvents reads the tail of Coraza's log and groups it by transaction.
func wafEvents(path string, limit int) []WAFEvent {
	out := []WAFEvent{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 4<<20 {
		f.Seek(st.Size()-4<<20, io.SeekStart)
	}
	byID := map[string]*WAFEvent{}
	var order []string
	get := func(id string) *WAFEvent {
		if e, ok := byID[id]; ok {
			return e
		}
		e := &WAFEvent{ID: id, Rules: []WAFRule{}}
		byID[id] = e
		order = append(order, id)
		return e
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.Contains(line, []byte(`"http.handlers.waf"`)) {
			continue
		}
		var l struct {
			TS       float64 `json:"ts"`
			Msg      string  `json:"msg"`
			Host     string  `json:"hostname"`
			URI      string  `json:"uri"`
			ClientIP string  `json:"client_ip"`
			UniqueID string  `json:"unique_id"`
		}
		if json.Unmarshal(line, &l) != nil {
			continue
		}
		ts := time.Unix(int64(l.TS), 0).UTC()
		if l.Msg == "WAF rule violation detected" && l.UniqueID != "" {
			e := get(l.UniqueID)
			e.Blocked, e.TS = true, ts
			e.Host, e.URI, e.IP = firstNonEmptyStr(e.Host, l.Host), firstNonEmptyStr(e.URI, l.URI), firstNonEmptyStr(e.IP, l.ClientIP)
			continue
		}
		if !strings.Contains(l.Msg, "Coraza:") {
			continue
		}
		fields := map[string]string{}
		for _, m := range reWAFField.FindAllStringSubmatch(l.Msg, -1) {
			if _, seen := fields[m[1]]; !seen {
				fields[m[1]] = m[2]
			}
		}
		// The rule's message is the second "msg" field; the first is the
		// generic log text. FindAll keeps the first, so look again.
		msgs := []string{}
		for _, m := range reWAFField.FindAllStringSubmatch(l.Msg, -1) {
			if m[1] == "msg" {
				msgs = append(msgs, m[2])
			}
		}
		uid := fields["unique_id"]
		id, _ := strconv.Atoi(fields["id"])
		if uid == "" || id == 0 {
			continue
		}
		e := get(uid)
		if e.TS.IsZero() || ts.After(e.TS) {
			e.TS = ts
		}
		e.Host, e.URI, e.IP = firstNonEmptyStr(e.Host, fields["hostname"]), firstNonEmptyStr(e.URI, fields["uri"]), firstNonEmptyStr(e.IP, fields["client"])
		rule := WAFRule{ID: id, Severity: fields["severity"], Data: cutStr(fields["data"], 200)}
		rule.Field, rule.Value = matchedField(fields["data"])
		rule.Value = cutStr(rule.Value, 200)
		if len(msgs) > 0 {
			rule.Msg = msgs[len(msgs)-1]
		}
		e.Rules = append(e.Rules, rule)
	}
	for i := len(order) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, *byID[order[i]])
	}
	return out
}

func cutStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// blockedBan is an active auto-ban with its country for the overview.
type blockedBan struct {
	autoban.Ban
	Country string `json:"country,omitempty"`
	ASN     uint   `json:"asn,omitempty"`
	ASNOrg  string `json:"asnOrg,omitempty"`
}

// handleBlockedOverview sums refusals per day and reason, the networks and
// operators (ASN) they came from, and lists the active auto-bans.
func (s *Server) handleBlockedOverview(w http.ResponseWriter, r *http.Request) {
	rngKey := r.URL.Query().Get("range")
	if rngKey == "" {
		rngKey = "30d"
	}
	rng, ok := firewallLogRanges[rngKey]
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_range", "range: 24h, 7d, 30d, 90d, 180d oder 360d")
		return
	}
	if s.Stats == nil {
		writeErr(w, http.StatusServiceUnavailable, "no_stats", "Tages-Statistik nicht aktiv")
		return
	}
	days := max(int(rng/(24*time.Hour)), 1)
	loc := s.Stats.Location()
	now := time.Now().In(loc)
	res := s.Stats.Query(now.AddDate(0, 0, -(days-1)), now, nil)
	type day struct {
		Date    string           `json:"date"`
		NoData  bool             `json:"noData,omitempty"`
		Blocked int64            `json:"blocked"`
		Blocks  map[string]int64 `json:"blocks"`
	}
	out := map[string]any{"range": rngKey, "timezone": loc.String()}
	var series []day
	for _, d := range res.Days {
		series = append(series, day{Date: d.Date, NoData: d.NoData, Blocked: d.Blocked, Blocks: d.Blocks})
	}
	out["days"] = series
	tot := res.Totals
	out["reasons"] = analytics.TopN(tot.Blocks, 20)
	out["nets"] = analytics.TopN(tot.Top["blockedNets"], 20)
	out["countries"] = analytics.TopN(tot.Top["blockedCountries"], 20)
	out["total"] = tot.Blocked
	asn := map[string]int64{}
	if s.Geo != nil {
		for ip, n := range tot.Top["blockedIps"] {
			if i := s.Geo.Lookup(ip); i.ASN != 0 {
				asn[fmt.Sprintf("AS%d %s", i.ASN, i.ASNOrg)] += n
			}
		}
	}
	out["asns"] = analytics.TopN(asn, 20)
	bans := []blockedBan{}
	if s.Bans != nil {
		active := map[string]bool{}
		for _, a := range s.Bans.Active() {
			active[a] = true
		}
		for _, b := range s.Bans.List() {
			if !active[b.IP] {
				continue
			}
			bb := blockedBan{Ban: b}
			if s.Geo != nil {
				i := s.Geo.Lookup(strings.TrimSuffix(b.IP, "/64"))
				bb.Country, bb.ASN, bb.ASNOrg = i.Country, i.ASN, i.ASNOrg
			}
			bans = append(bans, bb)
		}
	}
	out["bans"] = bans
	writeJSON(w, http.StatusOK, out)
}
