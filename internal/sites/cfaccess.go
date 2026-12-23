package sites

import (
	"fmt"
	"net/url"
	"strings"

	"caddyevolved/internal/cfaccess"
)

// CFAccess (D18) lets only requests through that carry a valid Cloudflare
// Access JWT for this application. caddy asks caddyEvolved locally
// (forward_auth), which checks signature, team, AUD and expiry.
type CFAccess struct {
	Team string `json:"team"` // <team>.cloudflareaccess.com
	AUD  string `json:"aud"`  // Application Audience (AUD) tag
}

func (c *CFAccess) normalize() {
	if c == nil {
		return
	}
	c.Team = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Team), ".cloudflareaccess.com"))
	c.Team = strings.TrimPrefix(c.Team, "https://")
	c.AUD = strings.ToLower(strings.TrimSpace(c.AUD))
}

func (c *CFAccess) validate() []string {
	if c == nil {
		return nil
	}
	var problems []string
	if !cfaccess.ValidTeam(c.Team) {
		problems = append(problems, "Cloudflare Access: Team-Name wie „homelab“ (aus homelab.cloudflareaccess.com)")
	}
	if !cfaccess.ValidAUD(c.AUD) {
		problems = append(problems, "Cloudflare Access: AUD-Tag (64 Hex-Zeichen, in Zero Trust → Access → Anwendung → Übersicht)")
	}
	return problems
}

// renderCFAccess asks caddyEvolved about every request. Without a way to
// make the header unforgeable (AOP or only-via-edge) or without the local
// verifier the site is closed – fail-closed on purpose.
func renderCFAccess(s Site, opt Options) string {
	if s.CFAccess == nil || s.Mode == ModeRaw {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t# Cloudflare Access: nur Anfragen mit gültigem Access-Token (geprüft von caddyEvolved)\n")
	if s.ClientAuth == nil && s.edgeOnly(opt) == nil {
		b.WriteString("\t# Gesperrt: Cloudflare Access braucht Authenticated Origin Pulls oder „Nur über Edge“, sonst ist der Header fälschbar\n")
		fmt.Fprintf(&b, "\t@cev_cfaccess_off path %s /*\n\thandle @cev_cfaccess_off {\n\t\tlog_append cev_block cf-access\n\t\trespond 403\n\t}\n", guardPad)
		return b.String()
	}
	u, err := url.Parse(opt.CFAccessVerify)
	if opt.CFAccessVerify == "" || err != nil {
		fmt.Fprintf(&b, "\t@cev_cfaccess_off path %s /*\n\thandle @cev_cfaccess_off {\n\t\tlog_append cev_block cf-access\n\t\trespond 403\n\t}\n", guardPad)
		return b.String()
	}
	fmt.Fprintf(&b, "\tforward_auth %s {\n\t\turi /api/cf-access/verify?site=%s\n", u.Scheme+"://"+u.Host, s.ID)
	if u.Scheme == "https" {
		// caddyEvolved's own UI certificate is self-signed; the hop stays on this host.
		b.WriteString("\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}
