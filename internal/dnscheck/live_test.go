//go:build live

package dnscheck

import "testing"

// Against the real resolvers, with well-known domains.
func TestLive(t *testing.T) {
	for _, d := range []string{"cloudflare.com", "google.com", "dnssec-failed.org"} {
		c, at, err := Default.CAA(t.Context(), "www."+d)
		s, serr := Default.DNSSEC(t.Context(), d)
		t.Logf("%s: %v (%s) %v – DNSSEC %s %v", d, c, at, err, s, serr)
	}
}
