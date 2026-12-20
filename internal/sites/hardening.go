package sites

import (
	"fmt"
	"strings"
	"time"
)

// Hardening tightens every HTTP server of caddy. Off by default; on, it
// sets limits that cost normal visitors nothing but stop slow-loris
// connections and oversized headers.
type Hardening struct {
	Enabled bool `json:"enabled"`
	// MaxHeaderKB caps request headers (default 32).
	MaxHeaderKB int `json:"maxHeaderKb,omitempty"`
	// ReadHeader, Idle and ReadBody are caddy durations ("10s", "2m").
	// ReadBody is empty by default: it limits the whole upload, and large
	// uploads on slow lines (photos, vault attachments) need longer.
	ReadHeader string `json:"readHeader,omitempty"`
	Idle       string `json:"idle,omitempty"`
	ReadBody   string `json:"readBody,omitempty"`
	// StrictSNIHost refuses requests whose Host differs from the TLS SNI.
	StrictSNIHost bool `json:"strictSniHost,omitempty"`
	// NoHTTP3 serves only HTTP/1.1 and HTTP/2 – for sites that are only
	// reached through a CDN or an own edge, which talks h1/h2 to the origin.
	NoHTTP3 bool `json:"noHttp3,omitempty"`
}

func (h *Hardening) normalize() {
	h.ReadHeader = strings.TrimSpace(h.ReadHeader)
	h.Idle = strings.TrimSpace(h.Idle)
	h.ReadBody = strings.TrimSpace(h.ReadBody)
	if !h.Enabled {
		return
	}
	if h.MaxHeaderKB == 0 {
		h.MaxHeaderKB = 32
	}
	if h.ReadHeader == "" {
		h.ReadHeader = "10s"
	}
	if h.Idle == "" {
		h.Idle = "2m"
	}
}

func (h Hardening) validate() []string {
	if !h.Enabled {
		return nil
	}
	var problems []string
	dur := func(v, what string, lo, hi time.Duration) {
		if v == "" {
			return
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < lo || d > hi {
			problems = append(problems, fmt.Sprintf("Server-Härtung: %s %q – Dauer zwischen %s und %s (z. B. 10s, 2m)", what, v, lo, hi))
		}
	}
	dur(h.ReadHeader, "Header lesen", time.Second, 5*time.Minute)
	dur(h.Idle, "Leerlauf", 10*time.Second, time.Hour)
	dur(h.ReadBody, "Body lesen", 5*time.Second, 24*time.Hour)
	if h.MaxHeaderKB < 4 || h.MaxHeaderKB > 1024 {
		problems = append(problems, "Server-Härtung: maximale Header-Größe zwischen 4 und 1024 KB")
	}
	return problems
}

// render writes the lines inside the global servers block.
func (h Hardening) render() string {
	if !h.Enabled {
		return ""
	}
	var b strings.Builder
	b.WriteString("\ttimeouts {\n")
	fmt.Fprintf(&b, "\t\tread_header %s\n", h.ReadHeader)
	if h.ReadBody != "" {
		fmt.Fprintf(&b, "\t\tread_body %s\n", h.ReadBody)
	}
	fmt.Fprintf(&b, "\t\tidle %s\n", h.Idle)
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tmax_header_size %dKiB\n", h.MaxHeaderKB)
	if h.StrictSNIHost {
		b.WriteString("\tstrict_sni_host on\n")
	}
	if h.NoHTTP3 {
		b.WriteString("\tprotocols h1 h2\n")
	}
	return b.String()
}
