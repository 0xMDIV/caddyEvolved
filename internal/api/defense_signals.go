package api

import (
	"fmt"
	"strings"

	"caddyevolved/internal/accesslog"
)

// Aggregate traffic can include legitimate users behind a shared gateway.
// These signals trigger reporting and review, never a ban on their own.
// All state is protected by attackDetector.mu.
type trafficSignals struct {
	minute   int64
	counts   map[string]int
	average  map[string]float64
	patterns map[string]map[string]bool
	pairs    int
	warnings []string
}

func (s *trafficSignals) take() []string {
	w := s.warnings
	s.warnings = nil
	return w
}

func (s *trafficSignals) warn(msg string) {
	if len(s.warnings) < 12 {
		s.warnings = append(s.warnings, msg)
	}
}

// Compare equal-duration buckets. Smooth completed minutes with weight
// 1/5. Drop stale baselines and bound memory even for arbitrary hostnames.
func (s *trafficSignals) observe(e accesslog.Entry, c defenseConfig) {
	m := e.TS.Unix() / 60
	if m < s.minute {
		return
	}
	if s.counts == nil || m != s.minute {
		avg := make(map[string]float64)
		if m == s.minute+1 {
			for k, n := range s.counts {
				if strings.HasPrefix(k, "net:") {
					continue
				}
				v := float64(n)
				if prev, ok := s.average[k]; ok {
					v = (prev*4 + v) / 5
				}
				avg[k] = v
			}
		}
		s.minute, s.average, s.counts = m, avg, map[string]int{}
		s.patterns = map[string]map[string]bool{}
		s.pairs = 0
	}
	count := func(k string, limit int) {
		if _, ok := s.counts[k]; !ok && len(s.counts) >= 8192 {
			return
		}
		s.counts[k]++
		if limit == 0 {
			avg, ok := s.average[k]
			if !ok {
				return
			}
			limit = max(30, int(avg*float64(c.SpikeFactor)))
		}
		if s.counts[k] == limit {
			s.warn(fmt.Sprintf("%s: %d/min", k, limit))
		}
	}
	host := clipRunes(e.Host, 128)
	count("total", 0)
	count("site:"+host, 0)
	if e.Block == accesslog.BlockWAF || e.Block == accesslog.BlockRateLimit || e.Status == 429 {
		kind := e.Block
		if e.Status == 429 {
			kind = accesslog.BlockRateLimit
		}
		count(kind, 0)
		count(kind+":"+host, 0)
	}
	if n := netOf(e.IP); n != "" {
		count("net:"+n, c.PerNetPerMin)
	}
	if s.pairs >= 20000 || (e.Block == "" && e.Status != 401 && e.Status != 403 && e.Status != 404 && e.Status != 429) {
		return
	}
	path, _, _ := strings.Cut(e.URI, "?")
	key := clipRunes(e.Method, 16) + " " + host + clipRunes(path, 128)
	ips := s.patterns[key]
	if ips == nil {
		ips = map[string]bool{}
		s.patterns[key] = ips
	}
	if ips[e.IP] || len(ips) >= c.PatternIPs {
		return
	}
	ips[e.IP] = true
	s.pairs++
	// Do not export paths from the access log in alarm messages.
	if len(ips) == c.PatternIPs {
		s.warn(fmt.Sprintf("%s: %d IPs / path", host, len(ips)))
	}
}
