package sites

import (
	"fmt"
	"net/netip"
	"strings"

	"caddyevolved/internal/blocklists"
)

// EdgeOnly (D10) makes a site accept connections only from its edge: the
// chosen CDN providers, own edge networks (a VPS, a WireGuard net) and the
// LAN. Everything else is dropped (abort) – a direct call to the public IP
// past the CDN gets no answer. The match is on the direct connection
// (remote_ip), never on a header a visitor could send.
type EdgeOnly struct {
	Enabled   bool     `json:"enabled"`
	Providers []string `json:"providers,omitempty"`
	Networks  []string `json:"networks,omitempty"`
	// NoLAN also refuses the private networks; off by default so nobody
	// locks themselves out at home.
	NoLAN bool `json:"noLan,omitempty"`
}

var edgeLAN = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}

func (e *EdgeOnly) normalize() {
	if e == nil {
		return
	}
	e.Providers = cleanList(e.Providers)
	e.Networks = cleanList(e.Networks)
}

func (e *EdgeOnly) validate() []string {
	if e == nil || !e.Enabled {
		return nil
	}
	var problems []string
	for _, id := range e.Providers {
		if _, ok := blocklists.ProxyByID(id); !ok {
			problems = append(problems, fmt.Sprintf("Nur über Edge: unbekannter Anbieter %q", id))
		}
	}
	for _, n := range e.Networks {
		if _, err := netip.ParsePrefix(n); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(n); err == nil {
			continue
		}
		problems = append(problems, fmt.Sprintf("Nur über Edge: %q ist keine IP und kein Bereich", n))
	}
	if len(e.Providers) == 0 && len(e.Networks) == 0 {
		problems = append(problems, "Nur über Edge: mindestens einen Anbieter oder ein eigenes Netz wählen")
	}
	return problems
}

// edgeOnly is the setting in force for s: its own, else the global one.
func (s Site) edgeOnly(opt Options) *EdgeOnly {
	if s.EdgeOnly != nil {
		if s.EdgeOnly.Enabled {
			return s.EdgeOnly
		}
		return nil
	}
	if g := opt.Global.EdgeOnly; g.Enabled {
		return &g
	}
	return nil
}

// EdgeRanges are the source networks e lets in.
func EdgeRanges(e EdgeOnly, opt Options) []string {
	var out []string
	for _, id := range e.Providers {
		r, ok := opt.ProxyRanges[id]
		if !ok || len(r) == 0 {
			if p, ok := blocklists.ProxyByID(id); ok {
				r = p.Builtin
			}
		}
		out = append(out, r...)
	}
	out = append(out, e.Networks...)
	if !e.NoLAN {
		out = append(out, edgeLAN...)
	}
	return out
}

// renderEdgeOnly drops connections from anywhere else. The guardPad path
// sorts it before every other handle block, like the file guard.
func renderEdgeOnly(s Site, opt Options) string {
	e := s.edgeOnly(opt)
	if e == nil || s.Mode == ModeRaw {
		return ""
	}
	ranges := EdgeRanges(*e, opt)
	var b strings.Builder
	b.WriteString("\t# Nur über Edge erreichbar (caddyEvolved): andere direkte Verbindungen werden getrennt\n")
	if len(ranges) == 0 {
		// Nothing allowed is still fail-closed: every connection is dropped.
		fmt.Fprintf(&b, "\t@cev_edge_only path %s /*\n", guardPad)
	} else {
		fmt.Fprintf(&b, "\t@cev_edge_only {\n\t\tpath %s /*\n\t\tnot remote_ip %s\n\t}\n", guardPad, strings.Join(ranges, " "))
	}
	b.WriteString("\thandle @cev_edge_only {\n\t\tlog_append cev_block edge-only\n\t\tabort\n\t}\n")
	return b.String()
}
