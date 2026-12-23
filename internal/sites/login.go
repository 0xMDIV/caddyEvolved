package sites

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Login puts a login portal in front of the site (H5): caddy asks the portal
// about every request (forward_auth) and passes the user's name on.
type Login struct {
	Provider string `json:"provider"` // key of LoginProviders or "custom"
	URL      string `json:"url"`      // where caddy reaches the portal, e.g. http://10.0.0.5:9091
	// URI and Headers are only used with "custom".
	URI     string   `json:"uri,omitempty"`
	Headers []string `json:"headers,omitempty"`
	// SkipPaths need no login, for apps with their own tokens.
	SkipPaths []string `json:"skipPaths,omitempty"`
	// Insecure accepts any certificate of the portal.
	Insecure bool `json:"insecure,omitempty"`
}

// LoginProvider is what a known portal expects.
type LoginProvider struct {
	URI     string
	Headers []string
	// Path is served by the portal on the site's own domain.
	Path string
}

// LoginProviders follow the caddy instructions of each project.
var LoginProviders = map[string]LoginProvider{
	"authelia": {URI: "/api/authz/forward-auth", Headers: []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"}},
	"authentik": {URI: "/outpost.goauthentik.io/auth/caddy", Path: "/outpost.goauthentik.io/*", Headers: []string{
		"X-Authentik-Username", "X-Authentik-Groups", "X-Authentik-Entitlements", "X-Authentik-Email", "X-Authentik-Name", "X-Authentik-Uid",
		"X-Authentik-Jwt", "X-Authentik-Meta-Jwks", "X-Authentik-Meta-Outpost", "X-Authentik-Meta-Provider", "X-Authentik-Meta-App", "X-Authentik-Meta-Version"}},
	"tinyauth": {URI: "/api/auth/caddy", Headers: []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"}},
}

var (
	reHeaderToken = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	reAuthURI     = regexp.MustCompile(`^/[A-Za-z0-9._~/%?=&-]*$`)
	reSkipPath    = regexp.MustCompile(`^/[A-Za-z0-9._~/%-]+\*?$`)
)

func (l *Login) normalize() {
	if l == nil {
		return
	}
	l.Provider = strings.ToLower(strings.TrimSpace(l.Provider))
	l.URL = strings.TrimRight(strings.TrimSpace(l.URL), "/")
	if l.URL != "" && !strings.Contains(l.URL, "://") {
		l.URL = "http://" + l.URL
	}
	l.URI = strings.TrimSpace(l.URI)
	l.Headers, l.SkipPaths = cleanList(l.Headers), cleanList(l.SkipPaths)
	if l.Provider != "custom" {
		l.URI, l.Headers = "", nil
	}
}

func (l *Login) spec() LoginProvider {
	if p, ok := LoginProviders[l.Provider]; ok {
		return p
	}
	return LoginProvider{URI: l.URI, Headers: l.Headers}
}

func (s Site) validateLogin() []string {
	l := s.Login
	if l == nil {
		return nil
	}
	var problems []string
	add := func(f string, a ...any) { problems = append(problems, "Login-Portal: "+fmt.Sprintf(f, a...)) }
	if s.Mode == ModeRaw || s.Mode == ModeRedirect {
		add("nicht bei Weiterleitungen und eigener Konfiguration")
	}
	if _, ok := LoginProviders[l.Provider]; !ok && l.Provider != "custom" {
		add("Anbieter %q unbekannt", l.Provider)
	}
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || !reUpstream.MatchString(u.Host) || u.Path != "" || u.RawQuery != "" || u.User != nil {
		add("Adresse wie http://192.168.1.10:9091, ohne Pfad")
	} else if slices.ContainsFunc(s.Domains, func(d string) bool { return strings.EqualFold(d, u.Hostname()) }) {
		add("Das Portal kann sich nicht selbst schützen")
	}
	if l.Provider == "custom" && !reAuthURI.MatchString(l.URI) {
		add("Prüfpfad wie /api/verify")
	}
	for _, h := range l.Headers {
		if !reHeaderToken.MatchString(h) {
			add("Header %q ungültig", h)
		}
	}
	for _, p := range l.SkipPaths {
		if !reSkipPath.MatchString(p) || strings.Trim(p, "/*") == "" {
			add("Ausnahme %q ungültig – z. B. /api/*, nicht die ganze Site", p)
		}
	}
	return problems
}

// renderLogin goes behind the filters and right before the site itself. An
// unreachable portal answers 502, so the site stays closed.
func renderLogin(s Site) string {
	l := s.Login
	if l == nil || s.Mode == ModeRaw || s.Mode == ModeRedirect {
		return ""
	}
	p := l.spec()
	var b strings.Builder
	b.WriteString("\t\t# Login-Portal\n")
	// Nobody may claim a user by sending these headers, on paths without
	// login either.
	for _, h := range p.Headers {
		fmt.Fprintf(&b, "\t\trequest_header -%s\n", h)
	}
	// https portals usually are a site of their own and need their name.
	var hop string
	if strings.HasPrefix(l.URL, "https://") {
		hop = "\t\t\theader_up Host {upstream_hostport}\n"
		if l.Insecure {
			hop += "\t\t\ttransport http {\n\t\t\t\ttls_insecure_skip_verify\n\t\t\t}\n"
		}
	}
	matcher := ""
	not := append([]string{}, l.SkipPaths...)
	if p.Path != "" {
		not = append(not, p.Path)
		if hop == "" {
			fmt.Fprintf(&b, "\t\treverse_proxy %s %s\n", p.Path, l.URL)
		} else {
			fmt.Fprintf(&b, "\t\treverse_proxy %s %s {\n%s\t\t}\n", p.Path, l.URL, hop)
		}
	}
	if len(not) > 0 {
		fmt.Fprintf(&b, "\t\t@cev_login not path %s\n", strings.Join(not, " "))
		matcher = "@cev_login "
	}
	fmt.Fprintf(&b, "\t\tforward_auth %s%s {\n\t\t\turi %s\n", matcher, l.URL, p.URI)
	if len(p.Headers) > 0 {
		fmt.Fprintf(&b, "\t\t\tcopy_headers %s\n", strings.Join(p.Headers, " "))
	}
	b.WriteString(hop + "\t\t}\n")
	return b.String()
}
