package sites

import (
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/plugins"
)

// Global holds the host-wide options caddyEvolved manages. They are rendered
// into one snippet that the main Caddyfile imports inside its global options
// block, so the operator's own global options stay untouched.
type Global struct {
	RealIP    RealIP    `json:"realIp"`
	DynDNS    DynDNS    `json:"dynDns"`
	CrowdSec  CrowdSec  `json:"crowdsec"`
	Tailscale Tailscale `json:"tailscale"`
	Cache     Cache     `json:"cache"`
	Firewall  Firewall  `json:"firewall"`
	// Hardening tightens caddy's HTTP servers (opt-in, see hardening.go).
	Hardening Hardening `json:"hardening"`
	// WAFAudit writes Coraza's audit log (JSON, relevant requests only).
	WAFAudit bool `json:"wafAudit,omitempty"`
	// Metrics serves caddy's Prometheus metrics to the LAN (metrics.go).
	Metrics Metrics `json:"metrics"`
	// EdgeOnly is the default for every site without its own (D10).
	EdgeOnly EdgeOnly `json:"edgeOnly"`
	// ErrorPages shows caddyEvolved's pages for errors caddy raises (pages.go).
	ErrorPages bool `json:"errorPages,omitempty"`
	// Wildcards replace single certificates per domain (wildcard.go).
	Wildcards []Wildcard `json:"wildcards,omitempty"`
}

// RealIP makes caddy trust proxies in front of it, so access lists, rate
// limits and logs see the visitor instead of the proxy.
type RealIP struct {
	// Providers are CDNs from blocklists.ProxyProviders, e.g. "cloudflare".
	Providers []string `json:"providers,omitempty"`
	// Cloudflare is the setting before providers existed; Normalize moves
	// it into Providers, so it is only read from old files.
	Cloudflare bool     `json:"cloudflare,omitempty"`
	Proxies    []string `json:"proxies,omitempty"` // further proxies, IPs or CIDRs
}

// Has reports whether a provider is switched on.
func (r RealIP) Has(id string) bool {
	return slices.Contains(r.Providers, id) || (id == "cloudflare" && r.Cloudflare)
}

// DynDNS keeps DNS records pointed at this host's public IP (caddy-dynamicdns).
type DynDNS struct {
	Enabled  bool        `json:"enabled"`
	Provider string      `json:"provider,omitempty"` // catalog id of a DNS plugin
	Domains  []DynDomain `json:"domains,omitempty"`
	Interval string      `json:"interval,omitempty"`
	IPv6     bool        `json:"ipv6"`
}

// DynDomain is one zone and the records in it; "@" is the zone itself.
type DynDomain struct {
	Zone  string   `json:"zone"`
	Names []string `json:"names"`
}

// CrowdSec connects to a CrowdSec Local API; the bouncer then runs on every
// site that does not opt out.
type CrowdSec struct {
	Enabled   bool   `json:"enabled"`
	APIURL    string `json:"apiUrl,omitempty"`
	AppSecURL string `json:"appsecUrl,omitempty"`
}

// Tailscale lets sites listen on the tailnet only (caddy-tailscale).
type Tailscale struct {
	Enabled   bool `json:"enabled"`
	Ephemeral bool `json:"ephemeral"`
}

// Cache is the Souin HTTP cache; sites switch it on individually.
type Cache struct {
	Enabled bool   `json:"enabled"`
	TTL     string `json:"ttl,omitempty"`
}

// Caps are the optional modules in the running caddy binary. Nothing is
// rendered for a module that is missing: caddy would reject the whole config.
type Caps struct {
	CloudflareIP bool            `json:"cloudflareIp"`
	DynDNS       bool            `json:"dynDns"`
	CrowdSec     bool            `json:"crowdsec"`
	AppSec       bool            `json:"appsec"`
	Tailscale    bool            `json:"tailscale"`
	Cache        bool            `json:"cache"`
	Brotli       bool            `json:"brotli"`
	WebDAV       bool            `json:"webdav"`
	Geo          bool            `json:"geo"`       // maxmind_geolocation matcher
	WAF          bool            `json:"waf"`       // coraza
	DailyRoll    bool            `json:"dailyRoll"` // log roll_interval, caddy ≥ 2.11
	Wildcard     bool            `json:"wildcard"`  // subdomains share a wildcard certificate, caddy ≥ 2.10
	DNS          map[string]bool `json:"dns"`       // provider names, e.g. "cloudflare"
}

// CapsFromModules reads the module IDs `caddy list-modules` prints.
func CapsFromModules(mods map[string]bool) Caps {
	c := Caps{
		CloudflareIP: mods["http.ip_sources.cloudflare"],
		DynDNS:       mods["dynamic_dns"],
		CrowdSec:     mods["http.handlers.crowdsec"],
		AppSec:       mods["http.handlers.appsec"],
		Tailscale:    mods["tailscale"],
		Cache:        mods["http.handlers.cache"],
		Brotli:       mods["http.encoders.br"],
		WebDAV:       mods["http.handlers.webdav"],
		Geo:          mods["http.matchers.maxmind_geolocation"],
		WAF:          mods["http.handlers.waf"],
		DNS:          map[string]bool{},
	}
	for m := range mods {
		if name, ok := strings.CutPrefix(m, "dns.providers."); ok {
			c.DNS[name] = true
		}
	}
	return c
}

var reCaddyVersion = regexp.MustCompile(`^v?(\d+)\.(\d+)`)

// HasDailyRoll reports whether this caddy version knows roll_interval.
func HasDailyRoll(version string) bool { return atLeast(version, 11) }

// ReusesWildcard reports whether this caddy version serves subdomains with
// an existing wildcard certificate instead of getting their own.
func ReusesWildcard(version string) bool { return atLeast(version, 10) }

// atLeast: caddy version ≥ 2.min.
func atLeast(version string, min int) bool {
	m := reCaddyVersion.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 2 || major == 2 && minor >= min
}

// CloudflareRanges are Cloudflare's built-in proxy ranges.
var CloudflareRanges = blocklists.CloudflareRanges

var (
	reZone     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	reRecord   = regexp.MustCompile(`^(@|\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)*)$`)
	reDuration = regexp.MustCompile(`^[0-9]{1,5}(s|m|h)$`)
)

// Normalize trims input and fills defaults.
func (g *Global) Normalize() {
	g.Hardening.normalize()
	g.RealIP.Proxies = cleanList(g.RealIP.Proxies)
	if g.RealIP.Cloudflare {
		g.RealIP.Providers = append(g.RealIP.Providers, "cloudflare")
		g.RealIP.Cloudflare = false
	}
	g.RealIP.Providers = cleanList(g.RealIP.Providers)
	slices.Sort(g.RealIP.Providers)
	g.RealIP.Providers = slices.Compact(g.RealIP.Providers)
	d := &g.DynDNS
	d.Provider = strings.TrimSpace(d.Provider)
	var doms []DynDomain
	for _, z := range d.Domains {
		z.Zone = strings.Trim(strings.ToLower(strings.TrimSpace(z.Zone)), ".")
		var names []string
		for _, n := range z.Names {
			n = strings.Trim(strings.ToLower(strings.TrimSpace(n)), ".")
			if n != "" {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			names = []string{"@"}
		}
		z.Names = names
		if z.Zone != "" {
			doms = append(doms, z)
		}
	}
	d.Domains = doms
	if d.Interval == "" {
		d.Interval = "5m"
	}
	g.CrowdSec.APIURL = strings.TrimSpace(g.CrowdSec.APIURL)
	if g.CrowdSec.APIURL == "" {
		g.CrowdSec.APIURL = "http://127.0.0.1:8080"
	}
	g.CrowdSec.AppSecURL = strings.TrimSpace(g.CrowdSec.AppSecURL)
	if g.Cache.TTL == "" {
		g.Cache.TTL = "120s"
	}
	g.Firewall.Normalize()
	g.Metrics.normalize()
	g.EdgeOnly.normalize()
	g.Wildcards = normalizeWildcards(g.Wildcards)
}

// Validate reports every problem, worded for the UI.
func (g Global) Validate() error {
	problems := g.Hardening.validate()
	for _, id := range g.RealIP.Providers {
		if _, ok := blocklists.ProxyByID(id); !ok {
			problems = append(problems, fmt.Sprintf("Unbekannter Proxy-Anbieter %q", id))
		}
	}
	if len(g.RealIP.Providers) > 1 {
		// Caddy takes the first visitor header present from any trusted
		// address, so a visitor coming through one CDN could send the
		// other's header with an invented IP.
		problems = append(problems, "Nur ein CDN gleichzeitig: sonst kann ein Besucher über das eine CDN den Header des anderen fälschen")
	}
	for _, p := range g.RealIP.Proxies {
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(p); err == nil {
			continue
		}
		problems = append(problems, fmt.Sprintf("Proxy %q: IP-Adresse oder Bereich wie 10.0.0.0/8", p))
	}
	if d := g.DynDNS; d.Enabled {
		if e, ok := plugins.ByID(d.Provider); !ok || e.Category != plugins.CatDNS {
			problems = append(problems, "DynDNS: DNS-Anbieter wählen")
		}
		if len(d.Domains) == 0 {
			problems = append(problems, "DynDNS: mindestens eine Domain")
		}
		for _, z := range d.Domains {
			if !reZone.MatchString(z.Zone) {
				problems = append(problems, fmt.Sprintf("DynDNS: Zone %q – z. B. example.com", z.Zone))
			}
			for _, n := range z.Names {
				if !reRecord.MatchString(n) {
					problems = append(problems, fmt.Sprintf("DynDNS: Eintrag %q – @ für die Domain selbst, sonst z. B. www", n))
				}
			}
		}
		if !reDuration.MatchString(d.Interval) {
			problems = append(problems, "DynDNS: Intervall wie 5m oder 1h")
		}
	}
	if c := g.CrowdSec; c.Enabled {
		for _, u := range []string{c.APIURL, c.AppSecURL} {
			if u == "" {
				continue
			}
			if p, err := url.Parse(u); err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
				problems = append(problems, fmt.Sprintf("CrowdSec: %q ist keine URL wie http://127.0.0.1:8080", u))
			}
		}
	}
	if g.Cache.Enabled && !reDuration.MatchString(g.Cache.TTL) {
		problems = append(problems, "Cache: Dauer wie 120s oder 10m")
	}
	problems = append(problems, g.Firewall.validate()...)
	problems = append(problems, g.Metrics.validate()...)
	problems = append(problems, g.EdgeOnly.validate()...)
	problems = append(problems, validateWildcards(g.Wildcards)...)
	if len(problems) > 0 {
		return &ValidationError{Problems: problems}
	}
	return nil
}

// crowdsecOn reports whether sites get the bouncer.
func (o Options) crowdsecOn() bool { return o.Caps.CrowdSec && o.Global.CrowdSec.Enabled }

// tailscaleOn reports whether sites may bind to the tailnet.
func (o Options) tailscaleOn() bool { return o.Caps.Tailscale && o.Global.Tailscale.Enabled }

// cacheOn reports whether sites may use the cache directive.
func (o Options) cacheOn() bool { return o.Caps.Cache && o.Global.Cache.Enabled }

// RenderGlobal produces the snippet imported into the global options block.
func RenderGlobal(o Options) string {
	g, c := o.Global, o.Caps
	var b strings.Builder
	b.WriteString("# Globale Optionen – verwaltet von caddyEvolved (WebUI → Plugins & Einstellungen).\n")
	b.WriteString("# Wird überschrieben; eigene globale Optionen gehören direkt in die Caddyfile.\n")

	if o.Roll.Private {
		b.WriteString("log default {\n\tformat filter {\n\t\twrap json\n\t\trequest>headers delete\n\t\tresp_headers delete\n")
		for _, field := range []string{"request>uri", "uri"} {
			fmt.Fprintf(&b, "\t\t%s regexp `%s` ?REDACTED\n", field, privateURI)
		}
		for _, field := range []string{"msg", "error"} {
			fmt.Fprintf(&b, "\t\t%s regexp `%s` REDACTED\n", field, privateMessage)
		}
		b.WriteString("\t}\n}\n")
	}
	// One servers block for trusted proxies and hardening.
	var servers strings.Builder
	if len(g.RealIP.Providers) > 0 || g.RealIP.Cloudflare || len(g.RealIP.Proxies) > 0 {
		var ranges, headers []string
		active := 0
		for _, p := range blocklists.ProxyProviders {
			if !g.RealIP.Has(p.ID) {
				continue
			}
			active++
			r, ok := o.ProxyRanges[p.ID]
			if !ok {
				r = p.Builtin
			}
			ranges = append(ranges, r...)
			if p.Header != "" {
				headers = append(headers, p.Header)
			}
		}
		ranges = append(ranges, g.RealIP.Proxies...)
		// The plugin keeps Cloudflare's list fresh but cannot hold other ranges.
		onlyCloudflare := g.RealIP.Has("cloudflare") && active == 1 && len(g.RealIP.Proxies) == 0
		if len(ranges) > 0 {
			if onlyCloudflare && c.CloudflareIP {
				servers.WriteString("\ttrusted_proxies cloudflare {\n\t\tinterval 12h\n\t\ttimeout 15s\n\t}\n")
			} else {
				fmt.Fprintf(&servers, "\ttrusted_proxies static %s\n", strings.Join(ranges, " "))
			}
			if len(headers) > 0 {
				// The provider names the visitor in its own header;
				// X-Forwarded-For stays as fallback for the other proxies.
				fmt.Fprintf(&servers, "\tclient_ip_headers %s X-Forwarded-For\n", strings.Join(headers, " "))
			}
			// Read X-Forwarded-For from the right and skip trusted hops: the
			// leftmost entry is whatever the visitor sent.
			servers.WriteString("\ttrusted_proxies_strict\n")
		}
	}
	servers.WriteString(g.Hardening.render())
	if servers.Len() > 0 {
		b.WriteString("servers {\n" + servers.String() + "}\n")
	}

	if d := g.DynDNS; d.Enabled && c.DynDNS && len(d.Domains) > 0 {
		if e, ok := plugins.ByID(d.Provider); ok && c.DNS[plugins.DNSName(e)] {
			b.WriteString("dynamic_dns {\n")
			fmt.Fprintf(&b, "\tprovider %s\n", plugins.DNSProviderSpec(e, "\t"))
			b.WriteString("\tdomains {\n")
			for _, z := range d.Domains {
				fmt.Fprintf(&b, "\t\t%s %s\n", z.Zone, strings.Join(z.Names, " "))
			}
			b.WriteString("\t}\n")
			fmt.Fprintf(&b, "\tcheck_interval %s\n", d.Interval)
			if d.IPv6 {
				b.WriteString("\tversions ipv4 ipv6\n")
			} else {
				b.WriteString("\tversions ipv4\n")
			}
			b.WriteString("}\n")
		}
	}

	b.WriteString(renderMetricsGlobal(o))
	if o.crowdsecOn() {
		b.WriteString("crowdsec {\n")
		fmt.Fprintf(&b, "\tapi_url %s\n", g.CrowdSec.APIURL)
		b.WriteString("\tapi_key {env.CROWDSEC_API_KEY}\n")
		b.WriteString("\tticker_interval 15s\n")
		if g.CrowdSec.AppSecURL != "" && c.AppSec {
			fmt.Fprintf(&b, "\tappsec_url %s\n", g.CrowdSec.AppSecURL)
		}
		b.WriteString("}\n")
	}

	if o.tailscaleOn() {
		b.WriteString("tailscale {\n\tauth_key {env.TS_AUTHKEY}\n")
		if o.StateDir != "" {
			fmt.Fprintf(&b, "\tstate_dir %s\n", filepath.ToSlash(filepath.Join(o.StateDir, "tailscale")))
		}
		if g.Tailscale.Ephemeral {
			b.WriteString("\tephemeral true\n")
		}
		b.WriteString("}\n")
	}

	if o.cacheOn() {
		fmt.Fprintf(&b, "cache {\n\tttl %s\n}\n", g.Cache.TTL)
	}

	if c.WAF && o.WAFLog != "" {
		// Coraza logs every rule match; a file of its own lets the Firewall
		// page name the rule behind a block.
		fmt.Fprintf(&b, "log cev_waf {\n\toutput file %s {\n\t\troll_size 10MiB\n\t\troll_keep 3\n\t}\n\tformat json\n\tinclude http.handlers.waf\n}\n",
			filepath.ToSlash(o.WAFLog))
	}
	return b.String()
}
