package sites

import (
	"fmt"
	"strings"
	"time"

	"caddyevolved/internal/ipspec"
)

// Staging (I6) marks a site as the test copy of another one. Final is the
// new version as it will be taken over; the copy itself only differs in its
// address and in what would get in the way of a test.
type Staging struct {
	Of     string `json:"of"`
	Public bool   `json:"public,omitempty"` // not only reachable from the own network
	Final  *Site  `json:"final"`
	// Base is UpdatedAt of the live site the new version was made from.
	Base time.Time `json:"base,omitzero"`
}

// StagingID is the id of a site's test copy.
func StagingID(id string) string { return strings.TrimRight(id[:min(len(id), 55)], "-") + "-staging" }

// Stage returns the test copy that serves the new version final on host, a
// name or ":port".
func Stage(final Site, host string, public bool, base time.Time) Site {
	final.Staging = nil
	final.Normalize()
	c := final
	c.ID, c.Domains, c.Enabled = StagingID(final.ID), []string{strings.ToLower(strings.TrimSpace(host))}, true
	c.Staging = &Staging{Of: final.ID, Public: public, Final: &final, Base: base}
	c.Cloudflare, c.Tailnet, c.Schedule = nil, "", nil
	if m := final.Maintenance; m != nil {
		off := *m
		off.Enabled, off.Until = false, time.Time{}
		c.Maintenance = &off
	}
	if !public {
		// Tests come from the own network, not through the edge.
		c.EdgeOnly, c.CFAccess, c.ClientAuth = &EdgeOnly{}, nil, nil
	}
	if strings.HasPrefix(c.Domains[0], ":") {
		c.TLS, c.DNSProvider, c.ClientAuth = TLSOff, "", nil // no name, no certificate
	}
	return c
}

func (s Site) validateStaging() []string {
	if s.Staging == nil {
		return nil
	}
	if len(s.Domains) != 1 || s.Domains[0] == "" || s.Mode == ModeRaw {
		return []string{"Test: braucht genau eine Adresse und keine eigene Konfiguration"}
	}
	if d := s.Domains[0]; d == ":80" || d == ":443" {
		return []string{"Test: Port 80 und 443 gehören den laufenden Sites, z. B. :8443 nehmen"}
	}
	return nil
}

func renderStaging(s Site, opt Options) string {
	if s.Staging == nil || s.Staging.Public {
		return ""
	}
	return fmt.Sprintf("\t# Testversion von %s: nur aus dem eigenen Netz\n\t@cev_staging {\n\t\tpath %s /*\n\t\tnot client_ip %s\n\t}\n\thandle @cev_staging {\n\t\trespond 404\n\t}\n",
		s.Staging.Of, guardPad, strings.Join(opt.caddyRanges([]string{ipspec.Private, "home"}), " "))
}
