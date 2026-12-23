package api

import (
	"net/http"
	"time"

	"caddyevolved/internal/analytics"
)

// livePoint is one request on the live map (J3).
type livePoint struct {
	TS      time.Time `json:"ts"`
	IP      string    `json:"ip"`
	Country string    `json:"country,omitempty"`
	Network string    `json:"network,omitempty"`
	Site    string    `json:"site"`
	Method  string    `json:"method"`
	Status  int       `json:"status"`
	Block   string    `json:"block,omitempty"`
}

func (s *Server) livePoint(ts time.Time, ip, country, site, method string, status int, block string) livePoint {
	p := livePoint{TS: ts, IP: ip, Country: country, Site: site, Method: method, Status: status, Block: block}
	if s.Geo != nil {
		i := s.Geo.Lookup(ip)
		p.Network = i.ASNOrg
		if p.Country == "" {
			p.Country = i.Country
		}
	}
	return p
}

// handleAnalyticsMap fills the map before the live stream takes over.
func (s *Server) handleAnalyticsMap(w http.ResponseWriter, r *http.Request) {
	out := []livePoint{}
	if s.Analytics != nil {
		var reqs []analytics.Request = s.Analytics.Recent(5000, nil)
		for i := len(reqs) - 1; i >= 0; i-- {
			q := reqs[i]
			if time.Since(q.TS) < time.Hour {
				out = append(out, s.livePoint(q.TS, q.IP, q.Country, q.Host, q.Method, q.Status, q.Block))
			}
		}
	}
	// A CDN header names countries without a database.
	geo := s.countryOf("8.8.8.8") != ""
	for _, p := range out {
		geo = geo || p.Country != ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": out, "geo": geo})
}
