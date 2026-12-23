package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/events"
	"caddyevolved/internal/ipspec"
)

// Proactive defence (F7): a rule-based detector in the daemon notices
// attacks within seconds and bans temporarily; the agent is woken
// afterwards to assess. The AI is never the only defence (latency, cost,
// provider outage). Every ban goes through the never-ban list.

// defenseConfig are the detector's thresholds.
type defenseConfig struct {
	SpikeFactor  int `json:"spikeFactor"`
	PatternIPs   int `json:"patternIps"`
	PerNetPerMin int `json:"perNetPerMin"`
	// PerIPPerMin: requests of one address per minute.
	PerIPPerMin int `json:"perIpPerMin"`
	// DeniedPerIPPerMin: 401/403/404/429 of one address per minute (brute
	// force, scans).
	DeniedPerIPPerMin int `json:"deniedPerIpPerMin"`
	// NetIPs: this many banned addresses from one /24 (/64) ban the net.
	NetIPs int `json:"netIps"`
	// BanMinutes is the first ban; a repeat doubles it (max 24 h).
	BanMinutes int `json:"banMinutes"`
	// MaxBansPerMin and MaxNetBans limit the detector itself.
	MaxBansPerMin int `json:"maxBansPerMin"`
	MaxNetBans    int `json:"maxNetBans"`
	// MaxSharePct: never ban more than this share of the addresses seen in
	// the last seven days (from 50 addresses on).
	MaxSharePct int `json:"maxSharePct"`
}

func (d *defenseConfig) defaults() {
	def := func(v *int, x int) {
		if *v == 0 {
			*v = x
		}
	}
	def(&d.SpikeFactor, 10)
	def(&d.PatternIPs, 25)
	def(&d.PerNetPerMin, 6000)
	def(&d.PerIPPerMin, 600)
	def(&d.DeniedPerIPPerMin, 60)
	def(&d.NetIPs, 8)
	def(&d.BanMinutes, 60)
	def(&d.MaxBansPerMin, 20)
	def(&d.MaxNetBans, 5)
	def(&d.MaxSharePct, 10)
}

func (d defenseConfig) validate() []string {
	var p []string
	in := func(v, lo, hi int, name string) {
		if v < lo || v > hi {
			p = append(p, fmt.Sprintf("Abwehr %s: %d bis %d", name, lo, hi))
		}
	}
	in(d.SpikeFactor, 2, 100, "Faktor")
	in(d.PatternIPs, 3, 1000, "IPs pro Muster")
	in(d.PerNetPerMin, 100, 10000000, "Anfragen pro Netz")
	in(d.PerIPPerMin, 30, 100000, "Anfragen pro IP und Minute")
	in(d.DeniedPerIPPerMin, 5, 10000, "Abweisungen pro IP und Minute")
	in(d.NetIPs, 2, 256, "gesperrte IPs pro Netz")
	in(d.BanMinutes, 5, 1440, "Sperrdauer in Minuten")
	in(d.MaxBansPerMin, 1, 500, "Sperren pro Minute")
	in(d.MaxNetBans, 0, 100, "Netz-Sperren")
	in(d.MaxSharePct, 1, 100, "Anteil der Besucher in %")
	return p
}

type ipCount struct {
	total, denied int
	flagged       bool
	sample, host  string
}

// attackIncident collects one attack from the first ban until ten quiet
// minutes.
type attackIncident struct {
	Start, Last time.Time
	Banned      []string
	Nets        []string
	Protected   map[string]string // address → why not banned
	Hosts       map[string]int
}

type attackDetector struct {
	signals  trafficSignals
	mu       sync.Mutex
	on       bool
	cfg      defenseConfig
	minute   int64
	perIP    map[string]*ipCount
	pending  []string
	seen     map[string]time.Time
	times    map[string]int // bans per key, for escalation
	perNet   map[string]int
	banMin   int64
	bansMin  int
	netBans  int
	incident *attackIncident
}

func (d *attackDetector) init() {
	if d.perIP == nil {
		d.perIP, d.seen, d.times, d.perNet = map[string]*ipCount{}, map[string]time.Time{}, map[string]int{}, map[string]int{}
	}
}

// observe counts one request; crossing a threshold queues the address.
func (s *Server) defenseObserve(e accesslog.Entry) {
	d := &s.defense
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on || e.IP == "" || time.Since(e.TS) > 2*time.Minute {
		return
	}
	d.init()
	if t, known := d.seen[e.IP]; (known || len(d.seen) < 50000) && e.TS.After(t) {
		d.seen[e.IP] = e.TS
	}
	if m := e.TS.Unix() / 60; m != d.minute {
		if m < d.minute {
			return // an old entry from a slow file
		}
		d.minute, d.perIP = m, map[string]*ipCount{}
	}
	d.signals.observe(e, d.cfg)
	c := d.perIP[e.IP]
	if c == nil {
		if len(d.perIP) > 100000 {
			return
		}
		c = &ipCount{}
		d.perIP[e.IP] = c
	}
	c.total++
	if e.Block == "" && (e.Status == 401 || e.Status == 403 || e.Status == 404 || e.Status == 429) {
		c.denied++
	}
	if !c.flagged && (c.total >= d.cfg.PerIPPerMin || c.denied >= d.cfg.DeniedPerIPPerMin) {
		c.flagged = true
		c.sample, c.host = e.Method+" "+e.Host+e.URI, e.Host
		d.pending = append(d.pending, e.IP)
	}
}

// defenseLoop acts every five seconds: a ban lands in under 30 s.
func (s *Server) defenseLoop(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.defenseTick(ctx, now)
		}
	}
}

func netOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

func (s *Server) defenseTick(ctx context.Context, now time.Time) {
	cfg := s.loadAgentConfig()
	d := &s.defense
	d.mu.Lock()
	d.init()
	d.on, d.cfg = cfg.ProactiveDefense, cfg.Defense
	pending := d.pending
	d.pending = nil
	counts := map[string]ipCount{}
	for _, ip := range pending {
		if c := d.perIP[ip]; c != nil {
			counts[ip] = *c
		}
	}
	for ip, t := range d.seen {
		if now.Sub(t) > 7*24*time.Hour {
			delete(d.seen, ip)
		}
	}
	visitors := len(d.seen)
	signals := d.signals.take()
	if !d.on {
		pending = nil
		signals = nil
		d.signals = trafficSignals{}
		d.perIP = map[string]*ipCount{}
	}
	d.mu.Unlock()
	if len(signals) > 0 {
		detail := strings.Join(signals, "; ")
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "defense", Summary: "Auffaellige Anfragemuster", Meta: map[string]any{"detail": detail}})
		if s.alarm != nil {
			s.alarm(AlarmSpike, "defense", false, "Auffaellige Anfragemuster", detail)
		}
		if cfg.Enabled && !cfg.Stopped && s.agentDue("defense", 30*time.Minute, now) {
			s.queueAgentRun("defense", detail)
		}
	}

	var active []netip.Prefix
	if len(pending) > 0 {
		active = ipspec.Prefixes(s.Bans.Active(), ipspec.Env{})
	}
	var banned []string
	started := false
	for _, ip := range pending {
		if ipspec.Contains(active, ip) {
			// Still knocking although banned: the attack goes on, but this
			// is neither another address nor another ban.
			d.mu.Lock()
			if d.incident != nil {
				d.incident.Last = now
			}
			d.mu.Unlock()
			continue
		}
		key0 := s.Bans.BanKey(ip)
		c := counts[ip]
		d.mu.Lock()
		if d.incident == nil {
			d.incident = &attackIncident{Start: now, Protected: map[string]string{}, Hosts: map[string]int{}}
			started = true
		}
		inc := d.incident
		inc.Last = now
		if c.host != "" {
			inc.Hosts[c.host]++
		}
		if m := now.Unix() / 60; m != d.banMin {
			d.banMin, d.bansMin = m, 0
		}
		limited := d.bansMin >= d.cfg.MaxBansPerMin
		share := visitors >= 50 && (len(inc.Banned)+1)*100 > visitors*d.cfg.MaxSharePct
		dur := time.Duration(d.cfg.BanMinutes) * time.Minute << min(d.times[key0], 5)
		d.mu.Unlock()
		if why, protected := s.NeverBan.Check(ip); protected {
			s.defenseNote(ip, why)
			continue
		}
		switch {
		case limited:
			s.defenseNote(ip, fmt.Sprintf("Grenze %d Sperren pro Minute erreicht", cfg.Defense.MaxBansPerMin))
			continue
		case share:
			s.defenseNote(ip, fmt.Sprintf("Grenze: mehr als %d %% der Besucher der letzten Stunde", cfg.Defense.MaxSharePct))
			continue
		}
		dur = min(dur, 24*time.Hour)
		detail := fmt.Sprintf("Angriffserkennung: %d Anfragen, %d abgewiesen in einer Minute, zuletzt %s", c.total, c.denied, c.sample)
		key, err := s.Bans.BanFor(ip, "attack", detail, dur)
		if err != nil {
			why := errText(err)
			if errors.Is(err, autoban.ErrExempt) {
				why = "ausgenommen (LAN, Allowlist, Proxy/CDN)"
			}
			s.defenseNote(ip, why)
			continue
		}
		banned = append(banned, key)
		d.mu.Lock()
		d.times[key] = min(d.times[key]+1, 5)
		d.bansMin++
		net := netOf(ip)
		fresh := !slices.Contains(inc.Banned, key)
		if fresh {
			inc.Banned = append(inc.Banned, key)
			d.perNet[net]++
		}
		netDue := d.bansMin < d.cfg.MaxBansPerMin && fresh && net != "" && d.perNet[net] == d.cfg.NetIPs && d.netBans < d.cfg.MaxNetBans
		d.mu.Unlock()
		if netDue {
			if nk, err := s.Bans.BanFor(net, "attack", fmt.Sprintf("Angriffserkennung: %d Adressen aus %s", cfg.Defense.NetIPs, net), dur); err == nil {
				d.mu.Lock()
				d.netBans++
				d.bansMin++
				inc.Nets = append(inc.Nets, nk)
				d.mu.Unlock()
				banned = append(banned, nk)
			} else {
				s.defenseNote(net, errText(err))
			}
		}
	}
	if len(banned) > 0 {
		s.Bans.TakeChanges()
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		_ = s.resyncSites(rctx, "Angriffserkennung: "+strings.Join(banned[:min(len(banned), 5)], ", ")+" gesperrt")
		cancel()
	}
	d.mu.Lock()
	inc := d.incident
	var ended *attackIncident
	if inc != nil && len(inc.Banned) == 0 && len(pending) > 0 && started && len(banned) == 0 {
		// Only protected addresses: a warning in the events, no attack.
		ended, d.incident = inc, nil
	} else if inc != nil && now.Sub(inc.Last) > 10*time.Minute {
		ended, d.incident = inc, nil
		d.perNet, d.netBans = map[string]int{}, 0
	}
	d.mu.Unlock()

	if ended != nil && len(ended.Banned) == 0 {
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "defense", OK: true,
			Summary: "Angriffserkennung: auffällige Adressen nicht gesperrt (geschützt)", Meta: map[string]any{"detail": protectedText(ended)}})
		return
	}
	if started && len(banned) > 0 {
		summary := fmt.Sprintf("Angriff erkannt: %d Adressen gesperrt", len(inc.Banned)+len(inc.Nets))
		text := incidentText(inc)
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "defense", OK: true, Summary: summary, Meta: map[string]any{"detail": text}})
		if s.alarm != nil {
			s.alarm(AlarmAttack, "attack", false, summary, text)
		}
		if cfg.Enabled && !cfg.Stopped && s.agentDue("defense", 30*time.Minute, now) {
			s.queueAgentRun("defense", clipRunes(text, 2000))
		}
	}
	if ended != nil {
		summary := fmt.Sprintf("Angriff vorbei: %d Adressen und %d Netze gesperrt, Dauer %s", len(ended.Banned), len(ended.Nets), ended.Last.Sub(ended.Start).Round(time.Minute))
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "defense", OK: true, Summary: summary, Meta: map[string]any{"detail": incidentText(ended)}})
		if s.alarm != nil {
			s.alarm(AlarmAttack, "attack", true, summary, incidentText(ended))
		}
	}
}

func (s *Server) defenseNote(ip, why string) {
	d := &s.defense
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.incident != nil && len(d.incident.Protected) < 100 {
		d.incident.Protected[ip] = why
	}
}

func incidentText(inc *attackIncident) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Gesperrt (befristet): %s", strings.Join(inc.Banned[:min(len(inc.Banned), 20)], ", "))
	if len(inc.Banned) > 20 {
		fmt.Fprintf(&b, " und %d weitere", len(inc.Banned)-20)
	}
	if len(inc.Nets) > 0 {
		fmt.Fprintf(&b, "\nNetze: %s", strings.Join(inc.Nets, ", "))
	}
	hosts := make([]string, 0, len(inc.Hosts))
	for h := range inc.Hosts {
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(a, b string) int { return inc.Hosts[b] - inc.Hosts[a] })
	if len(hosts) > 0 {
		fmt.Fprintf(&b, "\nBetroffene Sites: %s", strings.Join(hosts[:min(len(hosts), 5)], ", "))
	}
	if p := protectedText(inc); p != "" {
		b.WriteString("\n" + p)
	}
	return b.String()
}

func protectedText(inc *attackIncident) string {
	if len(inc.Protected) == 0 {
		return ""
	}
	var parts []string
	for ip, why := range inc.Protected {
		parts = append(parts, ip+" ("+why+")")
	}
	slices.Sort(parts)
	return "Nicht gesperrt (nur Warnung): " + strings.Join(parts, ", ")
}
