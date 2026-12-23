package api

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
)

// Acceptance F7: a flood from an outside address is banned within one
// tick (5 s), the same from the LAN is only a warning; many attacking
// addresses from one /24 ban the net; start and end are reported.
func TestAttackDetector(t *testing.T) {
	s, _ := agentServer(t, agentConfig{Level: AgentObserve, ProactiveDefense: true, Defense: defenseConfig{PerIPPerMin: 100, DeniedPerIPPerMin: 20, NetIPs: 3, BanMinutes: 60}})
	cfg := s.loadAgentConfig()
	cfg.Enabled = false // the detector works without the agent
	s.saveAgentConfig(cfg)
	var mu sync.Mutex
	var alarms []string
	s.alarm = func(kind, subject string, ok bool, summary, detail string) {
		if kind != AlarmAttack {
			return
		}
		mu.Lock()
		alarms = append(alarms, fmt.Sprintf("%s|%v|%s|%s", kind, ok, summary, detail))
		mu.Unlock()
	}
	now := time.Now()
	s.defenseTick(context.Background(), now) // switches the detector on
	flood := func(ip string, n, status int) {
		for range n {
			s.defenseObserve(accesslog.Entry{TS: time.Now(), IP: ip, Host: "vault.example.com", Method: "GET", URI: "/x", Status: status})
		}
	}
	flood("203.0.113.50", 120, 200) // flood
	flood("192.168.1.20", 500, 200) // LAN: never banned
	flood("198.51.100.7", 25, 401)  // brute force
	flood("198.51.100.8", 25, 404)  // scan
	flood("198.51.100.9", 25, 403)  // third from the same /24
	flood("203.0.113.99", 50, 200)  // below the threshold
	s.defenseTick(context.Background(), now.Add(5*time.Second))

	banned := map[string]string{}
	for _, b := range s.Bans.List() {
		banned[b.IP] = b.Reason
	}
	for _, ip := range []string{"203.0.113.50", "198.51.100.7", "198.51.100.8", "198.51.100.9", "198.51.100.0/24"} {
		if banned[ip] != "attack" {
			t.Errorf("%s nicht gesperrt: %v", ip, banned)
		}
	}
	for _, ip := range []string{"192.168.1.20", "203.0.113.99"} {
		if _, ok := banned[ip]; ok {
			t.Errorf("%s gesperrt", ip)
		}
	}
	for _, b := range s.Bans.List() {
		if d := b.Until.Sub(b.Since); d != time.Hour {
			t.Errorf("%s: Dauer %s", b.IP, d)
		}
	}
	mu.Lock()
	if len(alarms) != 1 || !strings.HasPrefix(alarms[0], "attack|false|Angriff erkannt") || !strings.Contains(alarms[0], "192.168.1.20") {
		t.Errorf("Meldung Beginn: %v", alarms)
	}
	mu.Unlock()
	// Ten quiet minutes end the incident.
	s.defenseTick(context.Background(), now.Add(11*time.Minute))
	mu.Lock()
	if len(alarms) != 2 || !strings.HasPrefix(alarms[1], "attack|true|Angriff vorbei") {
		t.Errorf("Meldung Ende: %v", alarms)
	}
	mu.Unlock()
}

// The detector is off by default and then counts nothing.
func TestAttackDetectorOff(t *testing.T) {
	s, _ := agentServer(t, agentConfig{Level: AgentObserve})
	s.defenseTick(context.Background(), time.Now())
	for range 1000 {
		s.defenseObserve(accesslog.Entry{TS: time.Now(), IP: "203.0.113.50", Status: 200})
	}
	s.defenseTick(context.Background(), time.Now())
	if len(s.Bans.List()) != 0 {
		t.Error("ohne Schalter gesperrt")
	}
}

func TestTrafficSignals(t *testing.T) {
	var s trafficSignals
	cfg := defenseConfig{SpikeFactor: 3, PatternIPs: 3, PerNetPerMin: 100}
	e := accesslog.Entry{Host: "vault.example", URI: "/login?private", IP: "192.0.2.1", TS: time.Unix(600, 0), Block: accesslog.BlockWAF}
	for range 10 {
		s.observe(e, cfg)
	}
	if len(s.take()) > 0 {
		t.Fatal("cold start")
	}
	e.TS = e.TS.Add(time.Minute)
	for i := range 100 {
		e.IP = fmt.Sprintf("192.0.2.%d", i+1)
		s.observe(e, cfg)
	}
	got := strings.Join(s.take(), " ")
	for _, key := range []string{"site:vault.example", "total:", "waf:", "IPs / path", "net:"} {
		if !strings.Contains(got, key) {
			t.Errorf("missing %s: %s", key, got)
		}
	}
	if strings.Contains(got, "private") || len(s.take()) != 0 {
		t.Fatal("unexpected signal data")
	}
}
