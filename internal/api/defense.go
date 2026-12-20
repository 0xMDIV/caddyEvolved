package api

import (
	"fmt"
	"sync"
)

// Proactive defence (F7): a rule-based detector in the daemon notices
// attacks within seconds and bans temporarily; the agent assesses
// afterwards. The AI is never the only defence.

// defenseConfig are the detector's thresholds.
type defenseConfig struct {
	// PerIPPerMin: requests of one address per minute.
	PerIPPerMin int `json:"perIpPerMin"`
	// DeniedPerIPPerMin: 401/403/404 of one address per minute (brute
	// force, scans).
	DeniedPerIPPerMin int `json:"deniedPerIpPerMin"`
	// NetIPs: this many attacking addresses from one /24 (/64) ban the net.
	NetIPs int `json:"netIps"`
	// BanMinutes is the first ban; a repeat doubles it (max 24 h).
	BanMinutes int `json:"banMinutes"`
	// MaxBansPerMin and MaxNetBans limit the detector itself.
	MaxBansPerMin int `json:"maxBansPerMin"`
	MaxNetBans    int `json:"maxNetBans"`
}

func (d *defenseConfig) defaults() {
	def := func(v *int, x int) {
		if *v == 0 {
			*v = x
		}
	}
	def(&d.PerIPPerMin, 600)
	def(&d.DeniedPerIPPerMin, 60)
	def(&d.NetIPs, 8)
	def(&d.BanMinutes, 60)
	def(&d.MaxBansPerMin, 20)
	def(&d.MaxNetBans, 5)
}

func (d defenseConfig) validate() []string {
	var p []string
	in := func(v, lo, hi int, name string) {
		if v < lo || v > hi {
			p = append(p, fmt.Sprintf("Abwehr %s: %d bis %d", name, lo, hi))
		}
	}
	in(d.PerIPPerMin, 30, 100000, "Anfragen pro IP und Minute")
	in(d.DeniedPerIPPerMin, 5, 10000, "Abweisungen pro IP und Minute")
	in(d.NetIPs, 2, 256, "angreifende IPs pro Netz")
	in(d.BanMinutes, 5, 1440, "Sperrdauer in Minuten")
	in(d.MaxBansPerMin, 1, 500, "Sperren pro Minute")
	in(d.MaxNetBans, 0, 100, "Netz-Sperren")
	return p
}

// attackDetector is filled in by the detector (F7).
type attackDetector struct {
	mu sync.Mutex
}
