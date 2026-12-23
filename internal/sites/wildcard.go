package sites

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"

	"caddyevolved/internal/plugins"
)

// Wildcard is one certificate for every name directly below Domain (H1).
// Certificates of single subdomains appear in the public Certificate
// Transparency logs; the wildcard hides the names. caddy (≥ 2.10) uses it
// for every site it covers instead of getting another one.
type Wildcard struct {
	Domain   string `json:"domain"`
	Provider string `json:"provider"` // catalog id of the DNS plugin
}

// WildcardFileName is the snippet of the wildcard sites in the sites dir.
const WildcardFileName = "_caddyevolved-wildcards.caddy"

func normalizeWildcards(list []Wildcard) []Wildcard {
	var out []Wildcard
	for _, w := range list {
		w.Domain = strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(w.Domain)), "*."), ".")
		w.Provider = strings.TrimSpace(w.Provider)
		if w.Domain != "" && !slices.ContainsFunc(out, func(x Wildcard) bool { return x.Domain == w.Domain }) {
			out = append(out, w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

func validateWildcards(list []Wildcard) []string {
	var problems []string
	for _, w := range list {
		if !reZone.MatchString(w.Domain) {
			problems = append(problems, fmt.Sprintf("Wildcard-Zertifikat: %q ist keine Domain wie example.com", w.Domain))
		} else if isPublicSuffix(w.Domain) {
			problems = append(problems, fmt.Sprintf("Wildcard-Zertifikat: unter %q registrieren andere ihre Domains – dafür stellt niemand ein Zertifikat aus", w.Domain))
		}
		if e, ok := plugins.ByID(w.Provider); !ok || e.Category != plugins.CatDNS {
			problems = append(problems, fmt.Sprintf("Wildcard-Zertifikat für %s: DNS-Anbieter wählen", w.Domain))
		}
	}
	return problems
}

func isPublicSuffix(domain string) bool {
	suffix, icann := publicsuffix.PublicSuffix(domain)
	return icann && suffix == domain
}

// hostOf strips scheme and port of a site address.
func hostOf(address string) string {
	h := strings.ToLower(strings.TrimSpace(address))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return h
}

// Covers reports whether the wildcard certificate is valid for host: names
// exactly one level below, not the domain itself.
func (w Wildcard) Covers(host string) bool {
	label, rest, ok := strings.Cut(hostOf(host), ".")
	return ok && label != "" && rest == w.Domain
}

// activeWildcards are those this caddy can serve and no site defines itself.
func activeWildcards(o Options, list []Site) []Wildcard {
	if !o.Caps.Wildcard {
		return nil
	}
	own := map[string]bool{}
	for _, s := range list {
		if s.Enabled {
			for _, d := range s.Domains {
				own[hostOf(d)] = true
			}
		}
	}
	var out []Wildcard
	for _, w := range o.Global.Wildcards {
		e, ok := plugins.ByID(w.Provider)
		if ok && o.Caps.DNS[plugins.DNSName(e)] && !own["*."+w.Domain] {
			out = append(out, w)
		}
	}
	return out
}

// RenderWildcards is one site per wildcard. It holds the certificate and
// ends connections to names without a site, as if nothing were there.
func RenderWildcards(o Options, list []Site) string {
	var b strings.Builder
	for _, w := range activeWildcards(o, list) {
		e, _ := plugins.ByID(w.Provider)
		if b.Len() == 0 {
			b.WriteString("# Wildcard-Zertifikate – verwaltet von caddyEvolved. Namen ohne eigene Site werden getrennt.\n")
		} else {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "*.%s {\n%s\tabort\n}\n", w.Domain, plugins.DNSTLSBlock(e))
	}
	return b.String()
}

// SuggestWildcards lists the domains whose public subdomains the sites use,
// without those that already have a wildcard.
func SuggestWildcards(list []Site, have []Wildcard) []string {
	seen := map[string]bool{}
	for _, w := range have {
		seen[w.Domain] = true
	}
	var out []string
	for _, s := range list {
		if s.TLS == TLSInternal || s.TLS == TLSOff {
			continue
		}
		for _, d := range s.Domains {
			h := strings.TrimPrefix(hostOf(d), "*.")
			_, parent, ok := strings.Cut(h, ".")
			if !ok || seen[parent] || !reZone.MatchString(parent) || isPublicSuffix(parent) {
				continue
			}
			if _, icann := publicsuffix.PublicSuffix(parent); !icann {
				continue // home.arpa, lan names: no public CA
			}
			seen[parent] = true
			out = append(out, parent)
		}
	}
	sort.Strings(out)
	return out
}

// WildcardsFromSites adds a wildcard for every suggested domain, with the
// DNS provider most sites use.
func WildcardsFromSites(list []Site, have []Wildcard) ([]Wildcard, error) {
	count := map[string]int{}
	for _, s := range list {
		if s.TLS == TLSDNS && s.DNSProvider != "" {
			count[s.DNSProvider]++
		}
	}
	for _, w := range have {
		count[w.Provider]++
	}
	provider := ""
	for p, n := range count {
		if provider == "" || n > count[provider] || n == count[provider] && p < provider {
			provider = p
		}
	}
	domains := SuggestWildcards(list, have)
	if len(domains) == 0 {
		if len(have) > 0 {
			return have, nil
		}
		return nil, fmt.Errorf("keine Site mit einer öffentlichen Subdomain")
	}
	if provider == "" {
		return nil, fmt.Errorf("noch keine Site nutzt die DNS-Challenge – den Anbieter unter Zertifikate → Wildcard wählen")
	}
	out := slices.Clone(have)
	for _, d := range domains {
		out = append(out, Wildcard{Domain: d, Provider: provider})
	}
	return normalizeWildcards(out), nil
}
