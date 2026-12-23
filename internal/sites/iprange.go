package sites

import (
	"fmt"
	"strings"

	"caddyevolved/internal/ipspec"
)

// IP fields use the notation of internal/ipspec: addresses, CIDR, wildcards
// (192.168.10.*) and aliases (lan, private, home, server, any). Wildcards
// are stored as CIDR; aliases stay and are resolved when rendering.

// ipList normalizes entries; invalid ones stay as written so Validate can
// name them.
func ipList(v []string) []string {
	v = cleanList(v)
	for i, s := range v {
		if n, err := ipspec.Normalize(s); err == nil {
			v[i] = n
		}
	}
	return v
}

// unmatchable stands in for an alias that resolves to nothing right now
// (home before the first lookup): no client has this address, so an allow
// list admits nobody and a block list blocks nobody instead of breaking
// the Caddyfile.
const unmatchable = "0.0.0.0/32"

// caddyRanges resolves entries into client_ip arguments.
func (o Options) caddyRanges(list []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range list {
		n, err := ipspec.Normalize(s)
		if err != nil {
			continue
		}
		rs := []string{"private_ranges"}
		if n != ipspec.Private {
			rs = ipspec.Ranges([]string{n}, o.IPEnv)
		}
		for _, r := range rs {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 && len(list) > 0 {
		return []string{unmatchable}
	}
	return out
}

// ipProblems checks a list; what says where it is, aliases which aliases
// the field allows (nil: none).
func ipProblems(what string, list []string, aliases ...string) []string {
	var problems []string
	for _, s := range list {
		n, err := ipspec.Normalize(s)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s %q: IP, Netz (192.168.10.0/24), Wildcard (192.168.10.*) oder %s", what, s, strings.Join(ipspec.Aliases, ", ")))
		case ipspec.IsAlias(n) && !contains(aliases, n):
			if len(aliases) == 0 {
				problems = append(problems, fmt.Sprintf("%s %q: hier nur Adressen und Netze, keine Aliase", what, s))
			} else {
				problems = append(problems, fmt.Sprintf("%s %q: hier erlaubt sind %s", what, s, strings.Join(aliases, ", ")))
			}
		}
	}
	return problems
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// Aliases an allow list may use: everything that does not change by the
// minute (ssh-sessions would need a reload per login).
var allowAliases = []string{ipspec.Any, ipspec.LAN, ipspec.Private, ipspec.Home, ipspec.Server}
