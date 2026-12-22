package sites

import (
	"fmt"
	"net/url"
	"strings"
)

// Guest access (H6): addresses in Options.Guests skip the access list and
// the country rules of that one site. Bans, block lists, network blocks,
// WAF and Cloudflare Access still apply.

// GuestPath is where the site takes guest links.
const GuestPath = "/caddyevolved-guest"

// GuestsPossible: the site has rules a guest could be exempted from.
func (s Site) GuestsPossible() bool { return s.Mode != ModeRaw && s.Mode != ModeRedirect }

// renderGuestLink hands the link to caddyEvolved, before the firewall and
// the access list, while a link of the site can still be opened.
func renderGuestLink(s Site, opt Options) string {
	u, err := url.Parse(opt.CFAccessVerify)
	if !opt.GuestLinks[s.ID] || !s.GuestsPossible() || opt.CFAccessVerify == "" || err != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\t# Gast-Link\n\t@cev_guest_link path %s %s\n\thandle @cev_guest_link {\n\t\trewrite * /api/guest?site=%s&{query}\n\t\treverse_proxy %s {\n\t\t\theader_up X-Cev-Guest-Ip {client_ip}\n", guardPad, GuestPath, s.ID, u.Scheme+"://"+u.Host)
	if u.Scheme == "https" {
		b.WriteString("\t\t\ttransport http {\n\t\t\t\ttls_insecure_skip_verify\n\t\t\t}\n")
	}
	b.WriteString("\t\t}\n\t}\n")
	return b.String()
}

// renderGuests marks admitted addresses for the firewall file.
func renderGuests(s Site, opt Options) string {
	nets := opt.Guests[s.ID]
	if len(nets) == 0 || !s.GuestsPossible() {
		return ""
	}
	return fmt.Sprintf("\t\t@cev_guest client_ip %s\n\t\tvars @cev_guest cev_guest 1\n", strings.Join(nets, " "))
}
