package sites

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"caddyevolved/internal/blocklists"
)

// Country source (D17): the country can come from a CDN header such as
// CF-IPCountry instead of the MaxMind database. The header is believed only
// when the direct connection (remote_ip) comes from that CDN's ranges –
// otherwise anyone could call the public IP past the CDN and claim
// "CF-IPCountry: DE".
const (
	CountryMaxMind         = ""                                 // default
	CountryCDNHeader       = "cdn-header"                       // header only; unknown counts as not allowed
	CountryCDNWithFallback = "cdn-header-with-maxmind-fallback" // header, else MaxMind
)

// CountryHeaders are the headers the CDNs send by themselves.
var CountryHeaders = map[string]string{
	"cloudflare": "CF-IPCountry",
	"cloudfront": "CloudFront-Viewer-Country",
}

// countryUnknown are codes that say nothing about the visitor's country:
// XX unknown, T1 Tor (Cloudflare). They count as not allowed.
var countryUnknown = []string{"XX", "T1"}

var reHeaderName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// countryHeader is the header name in force, "" if none.
func (f Firewall) countryHeader() string {
	if f.CountryHeader != "" {
		return f.CountryHeader
	}
	return CountryHeaders[f.CountryHeaderProvider]
}

func (f Firewall) validateCountrySource() []string {
	switch f.CountrySource {
	case CountryMaxMind:
		return nil
	case CountryCDNHeader, CountryCDNWithFallback:
	default:
		return []string{fmt.Sprintf("Firewall: Länder-Quelle %q unbekannt", f.CountrySource)}
	}
	var problems []string
	if f.CountryHeaderProvider != "custom" {
		if _, ok := blocklists.ProxyByID(f.CountryHeaderProvider); !ok {
			problems = append(problems, "Firewall: Länder-Header – Anbieter wählen (z. B. Cloudflare) oder „eigener Edge“")
		}
	}
	if h := f.countryHeader(); !reHeaderName.MatchString(h) {
		problems = append(problems, "Firewall: Länder-Header – Header-Name angeben (z. B. X-Country)")
	}
	if f.CountryHeaderProvider == "custom" && len(f.CountryHeaderNets) == 0 {
		problems = append(problems, "Firewall: Länder-Header vom eigenen Edge – dessen IP oder Netz angeben, sonst glaubt caddyEvolved dem Header nie")
	}
	for _, n := range f.CountryHeaderNets {
		if !validIPOrPrefix(n) {
			problems = append(problems, fmt.Sprintf("Firewall: Länder-Header – %q ist keine IP und kein Bereich", n))
		}
	}
	for _, c := range f.AllowCountries {
		for _, u := range countryUnknown {
			if c == u {
				problems = append(problems, fmt.Sprintf("Firewall: %s ist kein Land (unbekannt/Tor) und kann nicht erlaubt werden", c))
			}
		}
	}
	return problems
}

// countryHeaderRanges are the direct sources whose header is believed.
func (o Options) countryHeaderRanges(f Firewall) []string {
	var out []string
	if f.CountryHeaderProvider != "custom" {
		r, ok := o.ProxyRanges[f.CountryHeaderProvider]
		if !ok || len(r) == 0 {
			if p, ok := blocklists.ProxyByID(f.CountryHeaderProvider); ok {
				r = p.Builtin
			}
		}
		out = append(out, r...)
	}
	return append(out, f.CountryHeaderNets...)
}

// renderCountryFromHeader writes the header-based country rules into the
// firewall. trusted is "remote_ip in the CDN ranges and the header set".
func renderCountryFromHeader(b *strings.Builder, o Options, f Firewall, exempt func(bool), deny func(string, string)) {
	h := f.countryHeader()
	ranges := o.countryHeaderRanges(f)
	trusted := func(indent string) {
		writeIPLines(b, indent+"remote_ip", ranges)
		fmt.Fprintf(b, "%sheader %s *\n", indent, h)
	}
	if len(ranges) > 0 {
		// Log where the country came from (Analytics, firewall log).
		b.WriteString("\t\t@cev_fw_geo_cdn {\n")
		trusted("\t\t\t")
		b.WriteString("\t\t}\n")
		fmt.Fprintf(b, "\t\tlog_append @cev_fw_geo_cdn cev_country {http.request.header.%s}\n", h)
		b.WriteString("\t\tlog_append @cev_fw_geo_cdn cev_country_src cdn-header\n")

		b.WriteString("\t\t@cev_fw_geo_hdr {\n")
		exempt(true)
		writeIPLines(b, "\t\t\tremote_ip", ranges)
		if len(f.AllowCountries) > 0 {
			fmt.Fprintf(b, "\t\t\theader %s *\n", h)
			fmt.Fprintf(b, "\t\t\tnot header_regexp %s `(?i)^(%s)$`\n", h, strings.Join(f.AllowCountries, "|"))
		} else {
			fmt.Fprintf(b, "\t\t\theader_regexp %s `(?i)^(%s)$`\n", h, strings.Join(append(append([]string{}, f.BlockCountries...), countryUnknown...), "|"))
		}
		b.WriteString("\t\t}\n")
		deny("@cev_fw_geo_hdr", "firewall-country")
	}
	notTrusted := func() {
		if len(ranges) > 0 {
			b.WriteString("\t\t\tnot {\n")
			trusted("\t\t\t\t")
			b.WriteString("\t\t\t}\n")
		}
	}
	if f.CountrySource == CountryCDNWithFallback {
		if !(o.Caps.Geo && o.GeoDB != "") {
			return // no database: the header alone decides, the rest passes
		}
		b.WriteString("\t\t@cev_fw_geo {\n")
		exempt(true)
		notTrusted()
		renderMaxMindCountry(b, o, f)
		b.WriteString("\t\t}\n")
		deny("@cev_fw_geo", "firewall-country")
		return
	}
	// Header only: no trusted header means the country is unknown, which
	// counts as not allowed (the LAN and the allowlist stay exempt).
	b.WriteString("\t\t@cev_fw_geo_unknown {\n")
	exempt(true)
	notTrusted()
	b.WriteString("\t\t}\n")
	deny("@cev_fw_geo_unknown", "firewall-country")
}

func renderMaxMindCountry(b *strings.Builder, o Options, f Firewall) {
	fmt.Fprintf(b, "\t\t\tnot maxmind_geolocation {\n\t\t\t\tdb_path %s\n", slashPath(o.GeoDB))
	if len(f.AllowCountries) > 0 {
		fmt.Fprintf(b, "\t\t\t\tallow_countries %s\n", strings.Join(f.AllowCountries, " "))
	} else {
		fmt.Fprintf(b, "\t\t\t\tdeny_countries %s\n", strings.Join(f.BlockCountries, " "))
	}
	b.WriteString("\t\t\t}\n")
}

func validIPOrPrefix(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}
