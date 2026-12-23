package sites

import (
	"fmt"
	"net/url"
	"strings"
)

// LoginPath is where a site shows the login page of its access list.
const LoginPath = "/caddyevolved-login"

// SiteCookie holds the session of that login.
const SiteCookie = "cev_site"

// renderTwoFactor replaces basic_auth for lists with a second factor: caddy
// asks caddyEvolved about every request. Without caddyEvolved's address the
// site stays closed; while it is not running caddy answers 502.
func renderTwoFactor(a AccessList, site string, opt Options) string {
	u, err := url.Parse(opt.CFAccessVerify)
	if opt.CFAccessVerify == "" || opt.LoginKey == "" || err != nil {
		return "\t\t# Gesperrt: Anmeldung mit Code braucht caddyEvolved\n\t\trespond 403\n"
	}
	base := u.Scheme + "://" + u.Host
	query := fmt.Sprintf("site=%s&list=%s&k=%s", site, a.ID, opt.LoginKey)
	hop := "header_up X-Cev-Client-Ip {client_ip}\n"
	if u.Scheme == "https" {
		// caddyEvolved's own UI certificate is self-signed; the hop stays on this host.
		hop += "transport http {\n\ttls_insecure_skip_verify\n}\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "@cev_site_login path %s\nhandle @cev_site_login {\n\trewrite * /api/site-login?%s&{query}\n\treverse_proxy %s {\n%s\t}\n}\n", LoginPath, query, base, indentBy(hop, "\t\t"))
	fmt.Fprintf(&b, "forward_auth %s {\n\turi /api/site-auth?%s\n%s}\n", base, query, indentBy(hop, "\t"))
	// The service behind must not see the session.
	fmt.Fprintf(&b, "request_header Cookie \"(^|; *)%s=[^;]*\" \"\"\n", SiteCookie)
	return indentBy(b.String(), "\t\t")
}

func indentBy(s, by string) string {
	return by + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+by) + "\n"
}
