package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/analytics"
	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/certs"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sysstat"
)

// Alarms (D13): notable state changes go to ntfy or a webhook. Every
// occasion can be switched on and off; a problem is sent once when it
// appears, again only after the cooldown while it lasts, and once more
// when it is over.

// Alarm occasions.
const (
	AlarmReload   = "reload"   // validate or reload failed
	AlarmBackend  = "backend"  // backend down (D8)
	AlarmCert     = "cert"     // certificate expires in < 14 days
	AlarmLists    = "lists"    // block list stale or broken (D9/D15)
	AlarmCrowdSec = "crowdsec" // CrowdSec engine or bouncer silent (D2)
	AlarmSpike    = "spike"    // requests or blocks 10× the average
	AlarmErrors   = "errors"   // more than 5 % 5xx
	AlarmDisk     = "disk"     // a disk more than 90 % full
	AlarmAgent    = "agent"    // maintenance agent: report, budget stop, rollback
	AlarmAttack   = "attack"   // attack detector: start and end (F7)

	AlarmVuln        = "vuln"         // vulnerable code in a new caddy build (H7)
	AlarmBackup      = "backup"       // a copy of the backup elsewhere failed (I7)
	AlarmForeignCert = "foreign-cert" // certificate this caddy did not request (H2)
)

var alarmKinds = []string{AlarmReload, AlarmBackend, AlarmCert, AlarmLists, AlarmCrowdSec, AlarmSpike, AlarmErrors, AlarmDisk, AlarmAgent, AlarmAttack, AlarmForeignCert, AlarmVuln, AlarmBackup}

// AlarmTarget is where alarms go. The token stays on the server: reads
// only say whether one is set.
type AlarmTarget struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // "ntfy" | "webhook"
	URL   string `json:"url"`
	Topic string `json:"topic,omitempty"`
	Token string `json:"token,omitempty"`
	// TokenSet is the read view of Token.
	TokenSet bool `json:"tokenSet,omitempty"`
}

// AlarmSettings live in /etc/caddyevolved/alerts.json (0600: tokens).
type AlarmSettings struct {
	Targets     []AlarmTarget   `json:"targets"`
	Occasions   map[string]bool `json:"occasions"`
	CooldownMin int             `json:"cooldownMin"`
}

var reAlarmID = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
var reTopic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (a *AlarmSettings) normalize() {
	if a.Occasions == nil {
		a.Occasions = map[string]bool{}
	}
	if a.CooldownMin == 0 {
		a.CooldownMin = 60
	}
	if a.Targets == nil {
		a.Targets = []AlarmTarget{}
	}
	for i := range a.Targets {
		t := &a.Targets[i]
		t.URL, t.Topic = strings.TrimRight(strings.TrimSpace(t.URL), "/"), strings.TrimSpace(t.Topic)
	}
}

func (a AlarmSettings) validate() error {
	var problems []string
	if len(a.Targets) > 10 {
		problems = append(problems, "höchstens 10 Ziele")
	}
	seen := map[string]bool{}
	for _, t := range a.Targets {
		u, err := url.Parse(t.URL)
		switch {
		case !reAlarmID.MatchString(t.ID) || seen[t.ID] || t.ID == pushTarget:
			problems = append(problems, fmt.Sprintf("Ziel %q braucht eine eindeutige ID (a–z, 0–9, -)", t.ID))
		case t.Kind != "ntfy" && t.Kind != "webhook":
			problems = append(problems, fmt.Sprintf("Ziel %s: Art ntfy oder webhook", t.ID))
		case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
			problems = append(problems, fmt.Sprintf("Ziel %s: Adresse wie https://ntfy.sh", t.ID))
		case t.Kind == "ntfy" && !reTopic.MatchString(t.Topic):
			problems = append(problems, fmt.Sprintf("Ziel %s: Topic aus Buchstaben, Ziffern, _ und - (bis 64)", t.ID))
		case strings.ContainsAny(t.Token, "\r\n"):
			problems = append(problems, fmt.Sprintf("Ziel %s: Token ungültig", t.ID))
		}
		seen[t.ID] = true
	}
	for k := range a.Occasions {
		if !contains(alarmKinds, k) {
			problems = append(problems, "unbekannter Anlass "+k)
		}
	}
	if a.CooldownMin < 5 || a.CooldownMin > 24*60 {
		problems = append(problems, "Wiederholung frühestens nach 5 bis 1440 Minuten")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) alarmFile() string { return filepath.Join(s.Paths.Etc, "alerts.json") }

func (s *Server) loadAlarms() AlarmSettings {
	var a AlarmSettings
	if data, err := os.ReadFile(s.alarmFile()); err == nil {
		_ = json.Unmarshal(data, &a)
	}
	a.normalize()
	return a
}

// alarmState debounces: per occasion and subject the last state sent.
type alarmState struct {
	mu   sync.Mutex
	last map[string]alarmSent
	// send is swapped in tests.
	send func(ctx context.Context, t AlarmTarget, m alarmMessage) error
	// queue keeps the order: a recovery never overtakes its problem.
	queue chan alarmJob
	once  sync.Once
}

type alarmJob struct {
	targets []AlarmTarget
	m       alarmMessage
}

type alarmSent struct {
	ok bool
	at time.Time
}

type alarmMessage struct {
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	OK      bool      `json:"ok"`
	Summary string    `json:"summary"`
	Detail  string    `json:"detail,omitempty"`
	Host    string    `json:"host"`
	TS      time.Time `json:"ts"`
}

// due decides whether a report goes out and records it: a problem the
// first time and then after the cooldown; an all-clear only after a
// problem that was sent.
func (a *alarmState) due(key string, ok bool, cooldown time.Duration, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		a.last = map[string]alarmSent{}
	}
	prev, had := a.last[key]
	switch {
	case ok && (!had || prev.ok):
		return false
	case !ok && had && !prev.ok && now.Sub(prev.at) < cooldown:
		return false
	}
	a.last[key] = alarmSent{ok: ok, at: now}
	return true
}

// raiseAlarm reports a state of an occasion; it decides itself whether
// that is news. It never blocks the caller.
func (s *Server) raiseAlarm(kind, subject string, ok bool, summary, detail string) {
	s.publishAlarm(kind, subject, ok, summary, detail)
	cfg := s.loadAlarms()
	targets := s.alarmTargets(cfg)
	if !cfg.Occasions[kind] || len(targets) == 0 {
		return
	}
	if !s.alarms.due(kind+"|"+subject, ok, time.Duration(cfg.CooldownMin)*time.Minute, time.Now()) {
		return
	}
	host, _ := os.Hostname()
	m := alarmMessage{Kind: kind, Subject: subject, OK: ok, Summary: summary, Detail: detail, Host: host, TS: time.Now().UTC()}
	s.alarms.once.Do(func() {
		s.alarms.queue = make(chan alarmJob, 100)
		go func() {
			for j := range s.alarms.queue {
				s.deliverAlarm(context.Background(), j.targets, j.m)
			}
		}()
	})
	select {
	case s.alarms.queue <- alarmJob{targets, m}:
	default: // a flood: drop rather than block the caller
	}
}

func (s *Server) deliverAlarm(ctx context.Context, targets []AlarmTarget, m alarmMessage) []error {
	var errs []error
	for _, t := range targets {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		send := s.alarms.send
		if t.Kind == pushTarget {
			send = func(ctx context.Context, _ AlarmTarget, m alarmMessage) error { return s.pushAlarm(ctx, m) }
		}
		out := m
		if t.Kind != pushTarget { // a device has a language of its own
			out.Summary, out.Detail = s.outgoing(m.Summary), s.outgoing(m.Detail)
		}
		err := send(ctx, t, out)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.ID, err))
		}
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "alarm", OK: err == nil,
			Summary: "Alarm an " + t.ID + ": " + m.Summary, Error: errText(err), Meta: map[string]any{"kind": m.Kind, "target": t.ID}})
	}
	return errs
}

// sendAlarm posts one message: ntfy gets title, priority and tags as
// headers, a webhook the message as JSON.
func sendAlarm(ctx context.Context, t AlarmTarget, m alarmMessage) error {
	var req *http.Request
	var err error
	switch t.Kind {
	case "ntfy":
		body := m.Summary
		if m.Detail != "" {
			body += "\n" + m.Detail
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, t.URL+"/"+t.Topic, strings.NewReader(body))
		if err != nil {
			return err
		}
		title := "caddyEvolved"
		if m.Host != "" {
			title += " · " + m.Host
		}
		req.Header.Set("Title", title)
		if m.OK {
			req.Header.Set("Tags", "white_check_mark")
		} else {
			req.Header.Set("Tags", "warning")
			req.Header.Set("Priority", "high")
		}
	default:
		data, _ := json.Marshal(m)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "caddyEvolved")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// --- periodic checks -------------------------------------------------------

const alarmCheckEvery = 5 * time.Minute

func (s *Server) alarmLoop(ctx context.Context) {
	tick := time.NewTicker(alarmCheckEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if cfg := s.loadAlarms(); len(s.alarmTargets(cfg)) > 0 {
			s.checkAlarms(ctx, cfg)
		}
	}
}

// checkAlarms evaluates the polled occasions that are switched on.
func (s *Server) checkAlarms(ctx context.Context, cfg AlarmSettings) {
	if cfg.Occasions[AlarmCert] {
		if list, err := certs.List(s.Paths.CaddyStorage); err == nil {
			for _, c := range list {
				if c.Source == "internal" || c.Staging {
					continue
				}
				bad := c.DaysLeft < 14
				s.raiseAlarm(AlarmCert, c.Name, !bad, map[bool]string{
					true:  fmt.Sprintf("Zertifikat %s läuft in %d Tagen ab", strings.Join(c.Domains, ", "), c.DaysLeft),
					false: "Zertifikat " + strings.Join(c.Domains, ", ") + " erneuert"}[bad], "")
			}
		}
	}
	if cfg.Occasions[AlarmLists] {
		g := s.loadGlobal()
		if g.Firewall.Enabled {
			stat := blocklists.Stat(s.listDir(), g.Firewall.Lists)
			for _, id := range g.Firewall.Lists {
				l, ok := g.Firewall.ListByID(id)
				if !ok {
					continue
				}
				st := stat[id]
				age := blocklists.Age(s.listDir(), id)
				stale := age > 3*l.Interval()
				bad := st.Error != "" || stale
				detail := st.Error
				if stale && detail == "" {
					detail = fmt.Sprintf("seit %s nicht aktualisiert", age.Round(time.Hour))
				}
				s.raiseAlarm(AlarmLists, id, !bad, map[bool]string{true: "Sperrliste " + l.Name + " veraltet oder fehlerhaft", false: "Sperrliste " + l.Name + " wieder aktuell"}[bad], detail)
			}
		}
	}
	if cfg.Occasions[AlarmCrowdSec] {
		if st := s.crowdsecState(ctx); st.Enabled {
			bad, detail := false, ""
			switch {
			case st.Engine == "unreachable":
				bad, detail = true, "Engine nicht erreichbar: "+st.EngineError
			case st.LastPull != nil && time.Since(*st.LastPull) > 10*time.Minute:
				bad, detail = true, "Bouncer hat seit "+time.Since(*st.LastPull).Round(time.Minute).String()+" keine Entscheidungen geholt"
			}
			s.raiseAlarm(AlarmCrowdSec, "crowdsec", !bad, map[bool]string{true: "CrowdSec still", false: "CrowdSec arbeitet wieder"}[bad], detail)
		}
	}
	if s.Analytics != nil && (cfg.Occasions[AlarmSpike] || cfg.Occasions[AlarmErrors]) {
		rep := s.Analytics.Query(time.Hour, nil)
		spike, errRate := trafficAlarms(rep.Series)
		if cfg.Occasions[AlarmSpike] {
			s.raiseAlarm(AlarmSpike, "traffic", spike == "", map[bool]string{true: "Verkehr wieder normal", false: "Sprung im Verkehr"}[spike == ""], spike)
		}
		if cfg.Occasions[AlarmErrors] {
			bad := errRate > 0.05
			s.raiseAlarm(AlarmErrors, "5xx", !bad, map[bool]string{true: fmt.Sprintf("%.0f %% Serverfehler (5xx) in 15 Minuten", errRate*100), false: "Serverfehler wieder unter 5 %"}[bad], "")
		}
	}
	if cfg.Occasions[AlarmDisk] {
		for _, d := range sysstat.Disks("/", s.Paths.StateDir, s.Paths.LogDir, s.Paths.CaddyData) {
			if d.Total == 0 {
				continue
			}
			used := 1 - float64(d.Free)/float64(d.Total)
			bad := used > 0.9
			s.raiseAlarm(AlarmDisk, d.Path, !bad, map[bool]string{true: fmt.Sprintf("Platte %s zu %.0f %% voll", d.Path, used*100), false: "Platte " + d.Path + " wieder unter 90 %"}[bad], "")
		}
	}
}

// trafficAlarms reads a minute series of the last hour: spike names a
// jump (the last 5 minutes at 10× the hour's average, at least 50 a
// minute); errRate is the 5xx share of the last 15 minutes (from 50
// requests on, below that it says nothing).
func trafficAlarms(series []analytics.Point) (spike string, errRate float64) {
	if len(series) < 20 {
		return "", 0
	}
	recent, before := series[len(series)-5:], series[:len(series)-5]
	avg := func(ps []analytics.Point, f func(analytics.Point) int64) float64 {
		var n int64
		for _, p := range ps {
			n += f(p)
		}
		return float64(n) / float64(len(ps))
	}
	reqs := func(p analytics.Point) int64 { return p.Requests }
	blocks := func(p analytics.Point) int64 { return p.Blocked }
	if r, b := avg(recent, reqs), avg(before, reqs); r >= 50 && r > 10*max(b, 1) {
		spike = fmt.Sprintf("Anfragen: %.0f/min statt %.0f/min", r, b)
	} else if r, b := avg(recent, blocks), avg(before, blocks); r >= 50 && r > 10*max(b, 1) {
		spike = fmt.Sprintf("Sperren: %.0f/min statt %.0f/min", r, b)
	}
	var total, s5 int64
	for _, p := range series[len(series)-15:] {
		total += p.Requests
		s5 += p.S5xx
	}
	if total >= 50 {
		errRate = float64(s5) / float64(total)
	}
	return spike, errRate
}

// --- API ---------------------------------------------------------------------

func (a AlarmSettings) masked() AlarmSettings {
	out := a
	out.Targets = make([]AlarmTarget, len(a.Targets))
	for i, t := range a.Targets {
		t.TokenSet, t.Token = t.Token != "", ""
		out.Targets[i] = t
	}
	return out
}

func (s *Server) handleAlarmsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.loadAlarms().masked(), "occasions": alarmKinds})
}

// handleAlarmsSave stores the settings. A target sent without token but
// with tokenSet keeps its stored token.
func (s *Server) handleAlarmsSave(w http.ResponseWriter, r *http.Request) {
	var in AlarmSettings
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.normalize()
	old := map[string]AlarmTarget{}
	for _, t := range s.loadAlarms().Targets {
		old[t.ID] = t
	}
	for i := range in.Targets {
		t := &in.Targets[i]
		if t.Token == "" && t.TokenSet {
			prev := old[t.ID]
			if prev.Token != "" && (prev.URL != t.URL || prev.Kind != t.Kind || prev.Topic != t.Topic) {
				writeErr(w, http.StatusBadRequest, "token_target", "Token nach Zielwechsel neu eingeben")
				return
			}
			t.Token = prev.Token
		}
		t.TokenSet = false
	}
	if err := in.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", errText(err))
		return
	}
	data, _ := json.MarshalIndent(in, "", "  ")
	if err := os.WriteFile(s.alarmFile(), data, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "alarms", OK: true, Summary: fmt.Sprintf("Alarme gespeichert (%d Ziele)", len(in.Targets))})
	writeJSON(w, http.StatusOK, map[string]any{"settings": in.masked()})
}

// handleAlarmsTest sends a test message to every target (or one) now.
func (s *Server) handleAlarmsTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Target string `json:"target"`
	}
	_ = decode(r, &in)
	cfg := s.loadAlarms()
	var targets []AlarmTarget
	for _, t := range cfg.Targets {
		if in.Target == "" || in.Target == t.ID {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "no_target", "kein Ziel eingerichtet – erst speichern")
		return
	}
	host, _ := os.Hostname()
	m := alarmMessage{Kind: "test", Subject: "test", OK: true, Summary: "Testnachricht von caddyEvolved – Alarme kommen an.", Host: host, TS: time.Now().UTC()}
	errs := s.deliverAlarm(r.Context(), targets, m)
	results := map[string]string{}
	for _, t := range targets {
		results[t.ID] = "ok"
	}
	for _, e := range errs {
		id, msg, _ := strings.Cut(e.Error(), ": ")
		results[id] = msg
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "ok": len(errs) == 0})
}
