package sites

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/ipspec"
	"caddyevolved/internal/plugins"
)

// Normalize trims input and fills defaults.
func (s *Site) Normalize() {
	s.ID = strings.TrimSpace(strings.ToLower(s.ID))
	s.Domains = cleanList(s.Domains)
	s.Upstreams = cleanList(s.Upstreams)
	if s.Mode == "" {
		s.Mode = ModeProxy
	}
	if s.TLS == "" {
		s.TLS = TLSAuto
	}
	s.LBPolicy = strings.TrimSpace(s.LBPolicy)
	s.HealthURI = strings.TrimSpace(s.HealthURI)
	s.GuardOpenPaths = cleanGuardOpen(s.GuardOpenPaths)
	s.EdgeOnly.normalize()
	s.CFAccess.normalize()
	s.Login.normalize()
	s.Schedule.normalize()
	s.Status.normalize()
	s.HealthInterval, s.HealthTimeout, s.FailDuration = strings.TrimSpace(s.HealthInterval), strings.TrimSpace(s.HealthTimeout), strings.TrimSpace(s.FailDuration)
	s.RedirectTo = strings.TrimSpace(s.RedirectTo)
	s.Root = strings.TrimSpace(s.Root)
	s.DNSProvider = strings.TrimSpace(s.DNSProvider)
	s.AccessList = strings.TrimSpace(s.AccessList)
	s.Tailnet = strings.ToLower(strings.TrimSpace(s.Tailnet))
	if s.SecurityHeaders = strings.ToLower(strings.TrimSpace(s.SecurityHeaders)); s.SecurityHeaders == "off" {
		s.SecurityHeaders = HeadersOff
	}
	s.App = strings.ToLower(strings.TrimSpace(s.App))
	s.normalizeAdminPaths()
	s.normalizeMaintenance()
	s.normalizeUpstreams()
	s.normalizeSecurity()
	s.Extra = normText(s.Extra)
	s.Raw = normText(s.Raw)
}

func normText(s string) string {
	return strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), " \t\r\n")
}

var (
	reID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reDomain   = regexp.MustCompile(`^((\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)?(:[0-9]{1,5})?$`)
	reUpstream = regexp.MustCompile(`^(https?://|h2c://)?[A-Za-z0-9._\-\[\]:]+$`)
	reNode     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reLB       = regexp.MustCompile(`^(random|round_robin|least_conn|first|ip_hash|uri_hash|client_ip_hash|header [A-Za-z0-9-]+|cookie [A-Za-z0-9_-]+)?$`)
	rePath     = regexp.MustCompile(`^/[A-Za-z0-9._~/%-]*$`)
)

// Validate checks every structured field. These values are written into a
// Caddyfile verbatim, so anything that could open a block or start another
// directive is refused rather than escaped. Extra and Raw are expert fields
// whose content caddy itself validates before anything goes live.
func (s Site) Validate() error {
	var problems []string
	if !reID.MatchString(s.ID) {
		problems = append(problems, "ID: nur a-z, 0-9 und Bindestrich, max. 63 Zeichen")
	}
	if len(s.Domains) == 0 {
		problems = append(problems, "mindestens eine Domain (oder :Port) angeben")
	}
	for _, d := range s.Domains {
		if d == "" || !reDomain.MatchString(d) {
			problems = append(problems, fmt.Sprintf("Domain %q ungültig (ohne http://, z. B. app.example.com oder :8080)", d))
		}
	}
	if s.MaxBodyMB < 0 || s.MaxBodyMB > 102400 {
		problems = append(problems, "Body-Limit: 0 (keins) bis 102400 MB")
	}
	problems = append(problems, validGuardOpen(s.GuardOpenPaths)...)
	problems = append(problems, s.Scanner.validate()...)
	problems = append(problems, s.EdgeOnly.validate()...)
	problems = append(problems, s.ClientAuth.validate(s.TLS)...)
	problems = append(problems, s.CFAccess.validate()...)
	problems = append(problems, s.validateLogin()...)
	problems = append(problems, s.validateSchedule()...)
	problems = append(problems, s.validateStaging()...)
	problems = append(problems, s.validateStatus()...)
	switch s.SecurityHeaders {
	case HeadersOff, HeadersStandard, HeadersStrict:
	default:
		problems = append(problems, fmt.Sprintf("securityHeaders %q: off, standard oder strict", s.SecurityHeaders))
	}
	switch s.TLS {
	case TLSAuto, TLSInternal, TLSOff:
	case TLSDNS:
		if e, ok := plugins.ByID(s.DNSProvider); !ok || e.Category != plugins.CatDNS {
			problems = append(problems, "TLS per DNS braucht ein DNS-Plugin aus dem Katalog")
		}
	default:
		problems = append(problems, "TLS: auto, internal, dns oder off")
	}
	switch s.Mode {
	case ModeProxy:
		if len(s.Upstreams) == 0 {
			problems = append(problems, "mindestens ein Ziel (Upstream) angeben, z. B. 192.168.1.10:8080")
		}
		for _, u := range s.Upstreams {
			if !reUpstream.MatchString(u) {
				if strings.Contains(u, "/") {
					problems = append(problems, fmt.Sprintf("Ziel %q enthält einen Pfad – nur Host und Port angeben, z. B. 192.168.10.132:8006", u))
				} else {
					problems = append(problems, fmt.Sprintf("Ziel %q ungültig – Host und Port angeben, z. B. 192.168.10.132:8006", u))
				}
			}
		}
		if !reLB.MatchString(s.LBPolicy) {
			problems = append(problems, "Load-Balancing-Policy unbekannt")
		}
		if s.HealthURI != "" && !rePath.MatchString(s.HealthURI) {
			problems = append(problems, "Health-Check-Pfad muss mit / beginnen")
		}
		for name, d := range map[string]string{"Prüf-Intervall": s.HealthInterval, "Prüf-Timeout": s.HealthTimeout, "Fehler-Zeitfenster": s.FailDuration} {
			if d != "" && !reHealthDur.MatchString(d) {
				problems = append(problems, name+": Dauer wie 30s, 2m oder 500ms")
			}
		}
		if s.MaxFails < 0 || s.MaxFails > 100 {
			problems = append(problems, "Fehlversuche bis down: 1 bis 100")
		}
		if s.MaxFails > 0 && s.FailDuration == "" {
			problems = append(problems, "Fehlversuche bis down brauchen ein Fehler-Zeitfenster")
		}
	case ModeRedirect:
		u, err := url.Parse(s.RedirectTo)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(s.RedirectTo, " \t\n{}\"") {
			problems = append(problems, "Weiterleitungsziel muss eine URL wie https://neu.example.com sein")
		}
	case ModeStatic, ModeWebDAV:
		if !strings.HasPrefix(s.Root, "/") || strings.ContainsAny(s.Root, " \t\n{}\"") || strings.Contains(s.Root, "..") {
			problems = append(problems, "Verzeichnis muss ein absoluter Pfad ohne Leerzeichen sein")
		}
	case ModeStatus:
	case ModeRaw:
		if strings.TrimSpace(s.Raw) == "" {
			problems = append(problems, "Raw-Modus braucht Inhalt")
		}
	default:
		problems = append(problems, "Modus: proxy, redirect, static, webdav, status oder raw")
	}
	if s.Tailnet != "" && !reNode.MatchString(s.Tailnet) {
		problems = append(problems, "Tailnet-Name: nur a-z, 0-9 und Bindestrich, z. B. nas")
	}
	problems = append(problems, s.validateSecurity()...)
	if s.AccessList != "" && !reID.MatchString(s.AccessList) {
		problems = append(problems, "Access-List-ID ungültig")
	}
	problems = append(problems, s.Maintenance.validate()...)
	problems = append(problems, s.AdminPaths.validate()...)
	if s.App != "" && !reID.MatchString(s.App) {
		problems = append(problems, "app: id wie vaultwarden")
	}
	if !balanced(s.Extra) || !balanced(s.Raw) {
		problems = append(problems, "geschweifte Klammern in Zusatz/Raw sind nicht ausgeglichen")
	}
	if len(problems) > 0 {
		return &ValidationError{Problems: problems}
	}
	return nil
}

// ValidationError lists every field problem at once.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string { return strings.Join(e.Problems, "; ") }

// Options carries host-wide rendering settings.
type Options struct {
	// AccessLog is the shared JSON access log every site writes to; empty
	// disables request logging (tests, installer).
	AccessLog string
	// Roll is the rotation of that file; the zero value is caddy's default
	// behaviour as caddyEvolved always shipped it (50 MiB, keep 5, gzip).
	Roll LogRoll
	// GuardExtra are the operator's own path patterns refused on every site,
	// on top of the built-in rules (guard.go).
	GuardExtra []string
	// CFAccessVerify is caddyEvolved's own base URL caddy asks about
	// Cloudflare Access tokens (forward_auth), e.g. https://127.0.0.1:8484.
	CFAccessVerify string
	// LoginKey goes along with the questions about logins (sitelogin.go).
	LoginKey string
	// Global are the host-wide options (global.go); Caps says which optional
	// modules the running caddy has, so nothing unknown gets rendered.
	Global Global
	Caps   Caps
	// StateDir keeps plugin state such as the tailscale node keys.
	StateDir string
	// FirewallLists are the downloaded public blocklists by id; GeoDB and
	// ASNDB the DB-IP databases ("" while not downloaded). FirewallPath is
	// set by the Manager: the rule file the sites import.
	FirewallLists map[string][]string
	// ProxyRanges are the downloaded ranges of the trusted proxy providers by
	// id; a missing id falls back to the provider's built-in list.
	ProxyRanges  map[string][]string
	GeoDB, ASNDB string
	FirewallPath string
	// ErrorPagesPath is the shared error page file, set by the Manager.
	ErrorPagesPath string
	// WAFLog receives Coraza's rule matches, so the UI can name the rule
	// behind a block; empty leaves them in caddy's own log. WAFAuditLog is
	// Coraza's audit log, written when Global.WAFAudit is on.
	WAFLog      string
	WAFAuditLog string
	// AutoBanned are the addresses and /64 networks the auto-ban holds.
	AutoBanned []string
	// NeverBan are the never-ban networks written into the firewall file
	// (exempt from every block); IPEnv resolves aliases like lan and home.
	NeverBan []string
	IPEnv    ipspec.Env
	// Guests are the networks with guest access by site, GuestLinks the
	// sites that take a guest link right now (guests.go).
	Guests     map[string][]string
	GuestLinks map[string]bool
	// Now is the time schedules are evaluated for; zero ignores them.
	Now time.Time
}

// LogRoll configures caddy's file rotation. Field names follow the zero
// value = default rule, hence "Disabled" and "Uncompressed".
const privateURI = "(?i)([?].*|/(?:webhook(?:-test)?|api/sends|icons|dns-query)/.*|/[a-z0-9._~-]{32,}.*)$"
const privateMessage = "(?is)(\\[data\\s|bearer\\s|authorization:|cookie:|[?]|/(?:webhook(?:-test)?|api/sends|icons|dns-query)/|eyJ[a-z0-9_-]+\\.).*"

type LogRoll struct {
	Private      bool `json:"privateLog,omitempty"`
	Disabled     bool `json:"disabled"`
	SizeMB       int  `json:"sizeMb"`
	Keep         int  `json:"keep"`
	KeepDays     int  `json:"keepDays"`
	Uncompressed bool `json:"uncompressed"`
	LocalTime    bool `json:"localTime"`
	// Daily also starts a new file every day while KeepDays is set, so a
	// quiet log cannot hold older entries (caddy ≥ 2.11, Caps.DailyRoll).
	Daily bool `json:"-"`
	// RedactParams are query parameters shortened in the log on top of
	// accesslog.DefaultRedactParams.
	RedactParams []string `json:"redactParams,omitempty"`
}

// renderLog is the log directive every site shares. All sites must render it
// identically: caddy pools writers by filename and the first config wins.
func renderLog(path string, r LogRoll) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\tlog {\n\t\toutput file %s {\n", path)
	if r.Disabled {
		b.WriteString("\t\t\troll_disabled\n")
	} else {
		size, keep := r.SizeMB, r.Keep
		if size <= 0 {
			size = 50
		}
		if keep <= 0 {
			keep = 5
		}
		if r.Daily && r.KeepDays > 0 {
			keep += r.KeepDays // the daily files must not push out older days
		}
		fmt.Fprintf(&b, "\t\t\troll_size %dMiB\n\t\t\troll_keep %d\n", size, keep)
		if r.KeepDays > 0 {
			if r.Daily {
				b.WriteString("\t\t\troll_interval 24h\n")
			}
			fmt.Fprintf(&b, "\t\t\troll_keep_for %dh\n", r.KeepDays*24)
		}
		if r.Uncompressed {
			b.WriteString("\t\t\troll_uncompressed\n")
		}
		if r.LocalTime {
			b.WriteString("\t\t\troll_local_time\n")
		}
	}
	b.WriteString("\t\t}\n")
	// Credentials in URLs and API-key headers are cut to four characters
	// before they reach the file.
	pattern := accesslog.RedactPattern(append(append([]string{}, accesslog.DefaultRedactParams...), r.RedactParams...))
	b.WriteString("\t\tformat filter {\n\t\t\twrap json\n")
	if r.Private {
		b.WriteString("\t\t\trequest>headers delete\n\t\t\tresp_headers delete\n")
		fmt.Fprintf(&b, "\t\t\trequest>uri regexp `%s` ?REDACTED\n", privateURI)
		b.WriteString("\t\t}\n\t}\n")
		return b.String()
	}
	fmt.Fprintf(&b, "\t\t\trequest>uri regexp `%s` ${1}${2}******\n", pattern)
	fmt.Fprintf(&b, "\t\t\trequest>headers>Referer regexp `%s` ${1}${2}******\n", pattern)
	for _, h := range accesslog.DefaultRedactHeaders {
		fmt.Fprintf(&b, "\t\t\trequest>headers>%s regexp `%s` ${1}******\n", h, accesslog.RedactHeaderPattern)
	}
	b.WriteString("\t\t}\n\t}\n")
	return b.String()
}

// Render produces the snippet for a site without an access list.
func Render(s Site) string { return RenderWith(s, nil, Options{}) }

// RenderWith produces the snippet for one site. With an access list or a
// protection module, the checks and the site's handlers go into one `route`
// block so they run in the written order: deny first, then login, then the
// handler.
func RenderWith(s Site, acl *AccessList, opt Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s – verwaltet von caddyEvolved. Änderungen über die WebUI, sonst überschrieben.\n", s.ID)
	addrs := make([]string, 0, len(s.Domains))
	for _, d := range s.Domains {
		if s.TLS == TLSOff && !strings.HasPrefix(d, ":") {
			d = "http://" + d
		}
		addrs = append(addrs, d)
	}
	fmt.Fprintf(&b, "%s {\n", strings.Join(addrs, ", "))
	if s.Tailnet != "" && opt.tailscaleOn() {
		fmt.Fprintf(&b, "\tbind tailscale/%s\n", s.Tailnet)
	}

	var tls string
	switch s.TLS {
	case TLSInternal:
		tls = "\ttls internal\n"
	case TLSDNS:
		if e, ok := plugins.ByID(s.DNSProvider); ok {
			tls = plugins.DNSTLSBlock(e)
		}
	}
	if s.ClientAuth != nil && s.TLS != TLSOff {
		tls = withClientAuth(tls, s.ClientAuth)
	}
	b.WriteString(tls)
	if s.Compress && s.Mode != ModeRedirect {
		if opt.Caps.Brotli {
			b.WriteString("\tencode zstd br gzip\n")
		} else {
			b.WriteString("\tencode zstd gzip\n")
		}
	}
	b.WriteString(renderSecurityHeaders(s))
	if s.MaxBodyMB > 0 && s.Mode != ModeRedirect && s.Mode != ModeRaw {
		// Larger bodies end with 413 before the backend sees them.
		fmt.Fprintf(&b, "\trequest_body {\n\t\tmax_size %dMiB\n\t}\n", s.MaxBodyMB)
	}
	if opt.AccessLog != "" && !s.NoLog {
		// One file for all sites: caddy pools writers by filename, and the
		// analytics follower then reads a single log.
		b.WriteString(renderLog(opt.AccessLog, opt.Roll))
	}

	b.WriteString(renderEdgeOnly(s, opt))
	b.WriteString(renderScanner(s.Scanner))
	b.WriteString(renderStaging(s, opt))
	b.WriteString(renderGuardOpen(opt.GuardExtra, s.GuardOpenPaths))
	b.WriteString(renderGuestLink(s, opt))
	b.WriteString(renderCFAccess(s, opt))
	b.WriteString(renderAdminPaths(s, opt))
	b.WriteString(renderMaintenance(s, opt))
	b.WriteString(renderSchedule(s, opt))
	// Answers behind a cookie login must not reach the shared cache.
	if s.Cache && opt.cacheOn() && (acl == nil || !acl.TwoFactor) && (s.Mode == ModeProxy || s.Mode == ModeStatic) {
		b.WriteString("\tcache\n")
	}

	body := renderBody(s)
	if s.Mode == ModeStatus {
		body = renderStatus(s, opt)
	}
	if s.needsRoute(acl, opt) {
		b.WriteString("\troute {\n")
		guests := renderGuests(s, opt)
		b.WriteString(guests)
		if s.firewallOn(opt) {
			fmt.Fprintf(&b, "\t\timport %s\n", filepath.ToSlash(opt.FirewallPath))
		}
		if acl != nil {
			blocks := *acl
			if guests != "" {
				// Guests skip the blocks, not the password.
				blocks.Users = nil
				b.WriteString("\t\t@cev_no_guest not vars cev_guest 1\n\t\troute @cev_no_guest {\n" + indent(strings.TrimRight(renderACL(blocks, s.ID, opt, s.errorPagesOn(opt)), "\n")) + "\t\t}\n")
				blocks = AccessList{Name: acl.Name, ID: acl.ID, Users: acl.Users, TwoFactor: acl.TwoFactor}
			}
			b.WriteString(renderACL(blocks, s.ID, opt, s.errorPagesOn(opt)))
		}
		if sec := renderSecurity(s, opt); sec != "" && s.trusted(opt) {
			// Trusted addresses skip the filters, not the site's access list.
			fmt.Fprintf(&b, "\t\t@cev_fw_untrusted not client_ip %s\n", strings.Join(opt.caddyRanges(opt.Global.Firewall.Allow), " "))
			b.WriteString("\t\troute @cev_fw_untrusted {\n")
			b.WriteString(indent(strings.TrimRight(sec, "\n")))
			b.WriteString("\t\t}\n")
		} else {
			b.WriteString(sec)
		}
		b.WriteString(renderLogin(s))
		b.WriteString(indent(strings.TrimRight(body, "\n")))
		b.WriteString("\t}\n")
	} else {
		b.WriteString(body)
	}
	b.WriteString(renderErrors(s, opt))
	if s.Extra != "" {
		b.WriteString("\n\t# Zusatz\n")
		b.WriteString(indent(s.Extra))
	}
	b.WriteString("}\n")
	return b.String()
}

// renderBody is the site's handler part, indented one level.
func renderBody(s Site) string {
	var b strings.Builder
	switch s.Mode {
	case ModeProxy:
		fmt.Fprintf(&b, "\treverse_proxy %s", strings.Join(s.Upstreams, " "))
		var opts []string
		if s.LBPolicy != "" {
			opts = append(opts, "lb_policy "+s.LBPolicy)
		}
		if s.HealthURI != "" {
			opts = append(opts, "health_uri "+s.HealthURI)
			if s.HealthInterval != "" {
				opts = append(opts, "health_interval "+s.HealthInterval)
			}
			if s.HealthTimeout != "" {
				opts = append(opts, "health_timeout "+s.HealthTimeout)
			}
		}
		if s.FailDuration != "" {
			opts = append(opts, "fail_duration "+s.FailDuration)
			if s.MaxFails > 0 {
				opts = append(opts, fmt.Sprintf("max_fails %d", s.MaxFails))
			}
		}
		if s.UpstreamTLS || s.UpstreamInsecure {
			t := "transport http {\n\t\t\ttls\n"
			if s.UpstreamInsecure {
				t += "\t\t\ttls_insecure_skip_verify\n"
			}
			t += "\t\t}"
			opts = append(opts, t)
		}
		if len(opts) == 0 {
			b.WriteString("\n")
		} else {
			b.WriteString(" {\n")
			for _, o := range opts {
				b.WriteString("\t\t" + o + "\n")
			}
			b.WriteString("\t}\n")
		}
	case ModeRedirect:
		fmt.Fprintf(&b, "\tredir %s{uri} permanent\n", strings.TrimRight(s.RedirectTo, "/"))
	case ModeStatic:
		fmt.Fprintf(&b, "\troot * %s\n\tfile_server\n", s.Root)
	case ModeWebDAV:
		// route keeps the third-party directive out of caddy's global order.
		fmt.Fprintf(&b, "\troute {\n\t\twebdav {\n\t\t\troot %s\n\t\t}\n\t}\n", s.Root)
	case ModeRaw:
		b.WriteString(indent(s.Raw))
	}
	return b.String()
}

func indent(text string) string {
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "" {
			b.WriteString("\n")
			continue
		}
		b.WriteString("\t" + strings.TrimRight(l, " \t") + "\n")
	}
	return b.String()
}

func balanced(s string) bool {
	depth := 0
	for _, r := range s {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func checkDuplicates(list []Site) error {
	seen := map[string]string{}
	for _, s := range list {
		if !s.Enabled {
			continue
		}
		for _, d := range s.Domains {
			key := strings.ToLower(d)
			if other, ok := seen[key]; ok && other != s.ID {
				return &ValidationError{Problems: []string{fmt.Sprintf("Domain %s ist schon der Site %q zugeordnet", d, other)}}
			}
			seen[key] = s.ID
		}
	}
	return nil
}

// Slug derives an id from a domain.
func Slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	var b strings.Builder
	dash := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 50 {
		out = strings.Trim(out[:50], "-")
	}
	if out == "" {
		out = "site"
	}
	return out
}

func uniqueID(base string, list []Site) string {
	taken := map[string]bool{}
	for _, s := range list {
		taken[s.ID] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; ; i++ {
		id := fmt.Sprintf("%s-%d", base, i)
		if !taken[id] {
			return id
		}
	}
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func firstOr(v []string, def string) string {
	for _, x := range v {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return def
}

// normalizeUpstreams moves a scheme typed into an address onto the TLS switch,
// so "https://192.168.10.5:8006/" and "192.168.10.5:8006" + "Ziel spricht
// HTTPS" end up identical. Mixing the two forms otherwise makes caddy refuse
// the config ("scheme is HTTP but transport is configured for TLS").
func (s *Site) normalizeUpstreams() {
	for i, u := range s.Upstreams {
		lower := strings.ToLower(u)
		switch {
		case strings.HasPrefix(lower, "https://"):
			s.UpstreamTLS = true
			u = u[len("https://"):]
		case strings.HasPrefix(lower, "http://"):
			u = u[len("http://"):]
		}
		s.Upstreams[i] = strings.TrimRight(u, "/")
	}
	if s.UpstreamInsecure {
		s.UpstreamTLS = true
	}
}

var reHealthDur = regexp.MustCompile(`^[0-9]{1,5}(ms|s|m|h)$`)
