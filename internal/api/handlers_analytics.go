package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/analytics"
	"caddyevolved/internal/daystats"
	"caddyevolved/internal/events"
)

var analyticsRanges = map[string]time.Duration{
	"15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour,
	"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
}

// longRanges are answered from the day statistics, one point per day.
var longRanges = map[string]int{"90d": 90, "180d": 180, "360d": 360}

// dayReport builds an analytics report over the last n days (today
// included) from the day statistics.
func (s *Server) dayReport(n int, hosts []string, hidden ...netip.Addr) analytics.Report {
	loc := s.Stats.Location()
	now := time.Now().In(loc)
	from := now.AddDate(0, 0, -(n - 1))
	res := s.Stats.Query(from, now, hosts)
	toBucket := func(c daystats.Counters) analytics.Bucket {
		return analytics.Bucket{
			Requests: c.Requests, S2xx: c.S2xx, S3xx: c.S3xx, S4xx: c.S4xx, S5xx: c.S5xx,
			Blocked: c.Blocked, Bytes: c.Bytes, BytesIn: c.BytesIn, DurSum: c.DurSum, DurMax: c.DurMax,
			Streams: c.Streams, Lat: c.Lat,
		}
	}
	rep := analytics.Report{Step: "24h", Top: map[string][]analytics.Entry{}}
	for _, d := range res.Days {
		t, _ := time.ParseInLocation("2006-01-02", d.Date, loc)
		rep.Series = append(rep.Series, analytics.Point{T: t, Bucket: toBucket(d.Counters), AvgMs: d.AvgMs, P95Ms: d.P95Ms, NoData: d.NoData})
	}
	if len(rep.Series) > 0 {
		rep.From = rep.Series[0].T
	}
	rep.To = now
	tot := res.Totals
	rep.Totals = analytics.Point{T: rep.From, Bucket: toBucket(tot.Counters), AvgMs: tot.AvgMs, P95Ms: tot.P95Ms}
	hostCount := map[string]int64{}
	for h, ht := range res.Hosts {
		hostCount[h] = ht.Requests
		rep.Traffic = append(rep.Traffic, analytics.HostTraffic{Host: h, Requests: ht.Requests, BytesOut: ht.Bytes, BytesIn: ht.BytesIn})
	}
	sort.Slice(rep.Traffic, func(i, j int) bool { return rep.Traffic[i].BytesOut > rep.Traffic[j].BytesOut })
	rep.Hosts = analytics.TopN(hostCount, 50)
	top := tot.Top
	rep.Top["paths"] = analytics.TopN(top["paths"], 15)
	rep.Top["ips"] = analytics.TopIPs(top["ips"], 15, hidden)
	rep.Top["agents"] = analytics.TopN(top["agents"], 10)
	rep.Top["referers"] = analytics.TopN(top["referers"], 10)
	rep.Top["countries"] = analytics.TopN(top["countries"], 15)
	rep.Top["blockedIps"] = analytics.TopIPs(top["blockedIps"], 15, hidden)
	rep.Top["blockedCountries"] = analytics.TopN(top["blockedCountries"], 15)
	rep.Top["blockedNets"] = analytics.TopN(top["blockedNets"], 15)
	rep.Top["status"] = analytics.TopN(tot.Status, 20)
	rep.Top["tags"] = analytics.TopN(tot.Tags, 10)
	rep.Top["blocks"] = analytics.TopN(tot.Blocks, 15)
	return rep
}

// hostsFor maps a site id onto its domains; an unknown id is taken as a host.
func (s *Server) hostsFor(site string) []string {
	if site == "" {
		return nil
	}
	if st, err := s.Sites.Get(site); err == nil {
		var hosts []string
		for _, d := range st.Domains {
			if i := strings.LastIndex(d, ":"); i >= 0 {
				d = d[:i]
			}
			if d != "" {
				hosts = append(hosts, d)
			}
		}
		return hosts
	}
	return []string{site}
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if s.Analytics == nil {
		writeErr(w, http.StatusServiceUnavailable, "no_analytics", "Analytics nicht aktiv")
		return
	}
	q := r.URL.Query()
	rngKey := q.Get("range")
	if rngKey == "" {
		rngKey = "24h"
	}
	if days, ok := longRanges[rngKey]; ok {
		if s.Stats == nil {
			writeErr(w, http.StatusServiceUnavailable, "no_stats", "Tages-Statistik nicht aktiv")
			return
		}
		hidden := s.hiddenIPs(r)
		rep := s.dayReport(days, s.hostsFor(q.Get("site")), hidden...)
		writeJSON(w, http.StatusOK, map[string]any{"range": rngKey, "report": rep, "accessLog": s.Paths.AccessLog, "timezone": s.Stats.Location().String(), "hiddenIPs": hidden})
		return
	}
	rng, ok := analyticsRanges[rngKey]
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_range", "range: 15m, 1h, 6h, 24h, 7d, 30d, 90d, 180d oder 360d")
		return
	}
	hidden := s.hiddenIPs(r)
	rep := s.Analytics.Query(rng, s.hostsFor(q.Get("site")), hidden...)
	writeJSON(w, http.StatusOK, map[string]any{"range": rngKey, "report": rep, "accessLog": s.Paths.AccessLog, "hiddenIPs": hidden})
}

func (s *Server) handleAnalyticsRecent(w http.ResponseWriter, r *http.Request) {
	if s.Analytics == nil {
		writeErr(w, http.StatusServiceUnavailable, "no_analytics", "Analytics nicht aktiv")
		return
	}
	q := r.URL.Query()
	limit := parseIntDefault(q.Get("limit"), 100, 1, 300)
	reqs := s.Analytics.Recent(limit, s.hostsFor(q.Get("site")), s.hiddenIPs(r)...)
	ips := make([]string, len(reqs))
	for i, r := range reqs {
		ips[i] = r.IP
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs, "ipGeo": s.geoFor(ips)})
}

// handleAudit lists mutating API calls, newest first.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := parseIntDefault(r.URL.Query().Get("limit"), 200, 1, 1000)
	all := s.Events.Since("", 1000)
	out := make([]events.Event, 0, limit)
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		e := all[i]
		if e.Kind == events.KindAudit || e.Kind == events.KindAuth {
			out = append(out, e)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// statusRecorder captures the status code of a mutation for the audit log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// audit records every mutating API call after it ran. Only unsafe methods are
// wrapped, so streaming GET handlers keep their http.Flusher.
func (s *Server) audit(w http.ResponseWriter, r *http.Request, sess Session, next http.HandlerFunc) {
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	start := time.Now()
	next(rec, r)
	s.Events.Record(events.Event{
		Kind: events.KindAudit, Step: r.Method + " " + r.URL.Path, OK: rec.status < 400,
		Summary: fmt.Sprintf("%s %s → %d", r.Method, r.URL.Path, rec.status),
		Meta: map[string]any{
			"method": r.Method, "path": r.URL.Path, "status": rec.status,
			"remote": clientIP(r), "actor": actorOf(r, sess), "ms": time.Since(start).Milliseconds(),
		},
	})
}

// actorOf names who acts, for the audit log and the change history.
func actorOf(r *http.Request, sess Session) string {
	actor := "session " + shortID(sess.ID)
	switch {
	case sess.Agent:
		actor = "agent (Lauf " + strings.TrimPrefix(sess.ID, "agent-") + ")"
	case sess.Token != "":
		actor = "token " + sess.Token
		if via := r.Header.Get("X-CaddyEvolved-Via"); via != "" {
			actor += " (" + via + ")"
		}
	case sess.Bearer:
		actor = "cli " + shortID(sess.ID)
	case r.Header.Get("X-CaddyEvolved-Via") == "ai":
		// An AI proposal the user of this session approved.
		actor = "ai (chat " + r.Header.Get("X-CaddyEvolved-Chat") + ", " + actor + ")"
	}
	return actor
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// StartBackground prepares the access log directory, re-renders the sites
// with request logging when needed, and follows the log. It returns when
// ctx ends.
func (s *Server) StartBackground(ctx context.Context) {
	s.recoverRepairs()
	go s.diagnosticLoop(ctx)
	if s.Analytics == nil {
		return
	}
	if !s.Paths.IsPrefixed() {
		if err := ensureCaddyOwned(filepath.Dir(s.Paths.AccessLog)); err != nil {
			fmt.Fprintf(os.Stderr, "caddyevolved: Log-Verzeichnis: %v\n", err)
		}
		s.ensureAccessLog()
	}
	s.startNeverBan(ctx)
	_ = s.resyncSites(ctx, "Sites neu geschrieben (Log, Schutzregeln)")
	go s.resyncLoop(ctx)
	s.syncWebUISite(ctx)
	go s.autoBackupLoop(ctx)
	go s.offsiteLoop(ctx)
	go s.blockLoop(ctx)
	go s.instanceLoop(ctx)
	s.startStats(ctx)
	onEntry := []func(accesslog.Entry){s.metrics.observe, s.lokiObserve, s.defenseObserve, s.hass.rate.observe, s.streamObserve}
	if s.Bans != nil {
		onEntry = append(onEntry, s.Bans.Observe)
		s.Bans.OnBan(s.publishBan)
		go s.autobanLoop(ctx)
	}
	if s.Stats != nil {
		onEntry = append(onEntry, s.Stats.Add)
	}
	s.Analytics.OnEntry = func(e accesslog.Entry) {
		for _, f := range onEntry {
			f(e)
		}
	}
	go s.firewallLoop(ctx)
	go s.agentLoop(ctx)
	go s.defenseLoop(ctx)
	go s.backendLoop(ctx)
	go s.maintenanceLoop(ctx)
	go s.guestLoop(ctx)
	go s.scheduleLoop(ctx)
	go s.ctLoop(ctx)
	go s.alarmLoop(ctx)
	go s.lokiLoop(ctx)
	go s.hassLoop(ctx)
	go s.wafAuditLoop(ctx)
	go s.Sys.Run(ctx, 5*time.Second)
	s.Analytics.Follow(ctx, s.Paths.AccessLog)
}

// ensureCaddyOwned makes the log directory writable for the caddy user, the
// process that writes the access log.
func ensureCaddyOwned(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	u, err := user.Lookup("caddy")
	if err != nil {
		return nil // no caddy user: prefix or foreign install, leave as is
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.Chown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// ensureAccessLog creates the access log owned by caddy before anything else
// can. `caddy validate` provisions the loggers, and run by this root daemon
// it would otherwise create the file as root 0600, which the caddy service
// then cannot open. Cheap enough to run before every validation.
// The same holds for every log file the managed config names, such as the
// WAF log: a root-owned file there keeps caddy from starting at all.
func (s *Server) ensureAccessLog() {
	if s.Paths.IsPrefixed() {
		return
	}
	if s.Analytics != nil {
		ensureCaddyFile(s.Paths.AccessLog)
	}
	ensureCaddyFile(s.wafLog())
}

// ensureCaddyFile creates path (if missing) owned by the caddy user, 0640.
func ensureCaddyFile(path string) {
	u, err := user.Lookup("caddy")
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	f.Close()
	if st, err := os.Stat(path); err == nil {
		if sys, ok := fileOwner(st); ok && sys == uid {
			return
		}
	}
	os.Chown(path, uid, gid)
	os.Chmod(path, 0o640)
}

// startStats opens the per-day statistics and counts what the log holds
// beyond the last run (the first run: every rotated file still on disk).
// It runs before the follower, so live entries come after the backfill.
func (s *Server) startStats(ctx context.Context) {
	if s.Stats == nil && s.Paths.StatsDir != "" {
		st, err := daystats.Open(daystats.Config{Dir: s.Paths.StatsDir, Country: s.countryOf})
		if err != nil {
			fmt.Fprintf(os.Stderr, "caddyevolved: Tages-Statistik: %v\n", err)
			return
		}
		s.Stats = st
	}
	if s.Stats == nil {
		return
	}
	if err := s.Stats.CatchUp(s.Paths.AccessLog); err != nil {
		fmt.Fprintf(os.Stderr, "caddyevolved: Tages-Statistik nachholen: %v\n", err)
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				s.Stats.Flush()
				return
			case <-t.C:
				s.Stats.Flush()
			}
		}
	}()
}

// countryOf resolves an IP to its country code ("" without GeoIP).
func (s *Server) countryOf(ip string) string {
	if s.Geo == nil {
		return ""
	}
	return s.Geo.Lookup(ip).Country
}

// statsSettings is what the settings page shows about the day statistics.
func (s *Server) statsSettings() map[string]any {
	if s.Stats == nil {
		return map[string]any{"enabled": false}
	}
	loc := s.Stats.Location()
	name := loc.String()
	if name == "Local" {
		name = time.Now().In(loc).Format("MST -07:00")
		if tz := os.Getenv("TZ"); tz != "" {
			name = tz
		}
	}
	return map[string]any{
		"enabled": true, "retentionDays": s.Stats.Retention(), "anonDays": s.Stats.AnonDays(), "timezone": name, "firstDay": s.Stats.FirstDay(),
	}
}

func (s *Server) handleStatsSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.statsSettings())
}

func (s *Server) handleStatsSettingsPut(w http.ResponseWriter, r *http.Request) {
	if s.Stats == nil {
		writeErr(w, http.StatusServiceUnavailable, "no_stats", "Tages-Statistik nicht aktiv")
		return
	}
	var req struct {
		RetentionDays int  `json:"retentionDays"`
		AnonDays      *int `json:"anonDays"` // missing = unchanged
	}
	if err := decode(r, &req); err != nil || req.RetentionDays < 1 || req.RetentionDays > 3650 {
		writeErr(w, http.StatusBadRequest, "bad_retention", "retentionDays: 1 bis 3650")
		return
	}
	if err := s.Stats.SetRetention(req.RetentionDays); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", err.Error())
		return
	}
	if req.AnonDays != nil {
		if *req.AnonDays < 0 || *req.AnonDays > 3650 {
			writeErr(w, http.StatusBadRequest, "bad_retention", "anonDays: 0 (nie) bis 3650")
			return
		}
		if err := s.Stats.SetAnonDays(*req.AnonDays); err != nil {
			writeErr(w, http.StatusInternalServerError, "save_failed", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, s.statsSettings())
}
