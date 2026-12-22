// Package ipspec is the one notation for IP fields everywhere (firewall,
// never-ban, access lists, token IP limits, trusted proxies):
//
//	any, *          every address (v4 + v6)
//	lan             the local networks of the server (detected)
//	private         10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, fe80::/10
//	home            public IPv4 and IPv6 prefix of the connection (detected)
//	server          every address of the server itself
//	ssh-sessions    sources of active SSH connections
//	192.168.10.*    wildcards per trailing octet (stored as 192.168.10.0/24)
//	1.2.3.4, 10.0.0.0/8, 2001:db8::/32   single addresses and CIDR
//
// Aliases are stored as written and resolved when used, so a new home IP
// takes effect without editing anything.
package ipspec

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Aliases resolved from the environment.
const (
	Any         = "any"
	LAN         = "lan"
	Private     = "private"
	Home        = "home"
	Server      = "server"
	SSHSessions = "ssh-sessions"
)

// Aliases lists every alias, for help texts.
var Aliases = []string{Any, LAN, Private, Home, Server, SSHSessions}

// PrivateRanges are the private, CGNAT, ULA and link-local ranges.
var PrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Env holds what the aliases stand for right now.
type Env struct {
	Server []netip.Prefix `json:"server"`
	LAN    []netip.Prefix `json:"lan"`
	Home   []netip.Prefix `json:"home"`
	SSH    []netip.Prefix `json:"sshSessions"`
}

var aliasSpelling = map[string]string{
	"*": Any, "all": Any, Any: Any,
	LAN: LAN, "local": LAN,
	Private: Private, "private_ranges": Private,
	Home:   Home,
	Server: Server, "self": Server,
	SSHSessions: SSHSessions, "ssh-session": SSHSessions, "ssh": SSHSessions,
}

// IsAlias reports whether a normalized entry is an alias.
func IsAlias(s string) bool { _, ok := aliasSpelling[s]; return ok && aliasSpelling[s] == s }

// Normalize checks one entry and returns its stored form: aliases in lower
// case, wildcards as CIDR, CIDR masked, IPv4-mapped IPv6 as IPv4.
func Normalize(s string) (string, error) {
	in := strings.TrimSpace(s)
	low := strings.ToLower(in)
	if a, ok := aliasSpelling[low]; ok {
		return a, nil
	}
	if in == "" {
		return "", errors.New("leer")
	}
	if strings.Contains(in, "*") {
		p, err := wildcard(in)
		if err != nil {
			return "", err
		}
		return p.String(), nil
	}
	if strings.Contains(in, "/") {
		p, err := netip.ParsePrefix(low)
		if err != nil {
			return "", fmt.Errorf("%q: kein gültiges Netz (z. B. 192.168.10.0/24)", in)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(low)
	if err != nil {
		return "", fmt.Errorf("%q: keine IP-Adresse, kein Netz und keiner von %s", in, strings.Join(Aliases, ", "))
	}
	return a.Unmap().WithZone("").String(), nil
}

// wildcard turns 192.168.10.* / 10.*.*.* / 10.* into a prefix; stars only
// at the end, whole octets only.
func wildcard(s string) (netip.Prefix, error) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Prefix{}, fmt.Errorf("%q: zu viele Oktette", s)
	}
	var oct [4]byte
	fixed := 0
	star := false
	for i, p := range parts {
		if p == "*" {
			star = true
			continue
		}
		if star {
			return netip.Prefix{}, fmt.Errorf("%q: * nur am Ende (192.168.10.* oder 10.*.*.*)", s)
		}
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n < 0 || n > 255 || fmt.Sprint(n) != p {
			return netip.Prefix{}, fmt.Errorf("%q: Oktett %q ungültig", s, p)
		}
		oct[i] = byte(n)
		fixed++
	}
	if !star || fixed == 0 {
		return netip.Prefix{}, fmt.Errorf("%q: Wildcard wie 192.168.10.*", s)
	}
	return netip.PrefixFrom(netip.AddrFrom4(oct), fixed*8), nil
}

// Valid reports whether s is a correct entry.
func Valid(s string) bool { _, err := Normalize(s); return err == nil }

// Expand resolves one entry to the networks behind it.
func Expand(s string, env Env) ([]netip.Prefix, error) {
	n, err := Normalize(s)
	if err != nil {
		return nil, err
	}
	switch n {
	case Any:
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, nil
	case LAN:
		return env.LAN, nil
	case Private:
		return PrivateRanges, nil
	case Home:
		return env.Home, nil
	case Server:
		return env.Server, nil
	case SSHSessions:
		return env.SSH, nil
	}
	if p, err := netip.ParsePrefix(n); err == nil {
		return []netip.Prefix{p}, nil
	}
	a := netip.MustParseAddr(n)
	return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}, nil
}

// Ranges resolves a list into caddy client_ip arguments: single addresses
// without /32, each network once, unknown or empty aliases left out.
func Ranges(list []string, env Env) []string {
	var out []string
	seen := map[netip.Prefix]bool{}
	for _, s := range list {
		ps, err := Expand(s, env)
		if err != nil {
			continue
		}
		for _, p := range ps {
			if seen[p] {
				continue
			}
			seen[p] = true
			if p.IsSingleIP() {
				out = append(out, p.Addr().String())
			} else {
				out = append(out, p.String())
			}
		}
	}
	return out
}

// Prefixes resolves a list into networks (each once).
func Prefixes(list []string, env Env) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range Ranges(list, env) {
		if p, err := netip.ParsePrefix(r); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(r); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// Contains reports whether ip lies in one of nets.
func Contains(nets []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		if p, perr := netip.ParsePrefix(strings.TrimSpace(ip)); perr == nil {
			a = p.Addr()
		} else {
			return false
		}
	}
	a = a.Unmap().WithZone("")
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Warning names a risk of an entry in an allow list ("" if none): every
// address, or networks so large they hold millions of strangers.
func Warning(s string) string {
	n, err := Normalize(s)
	if err != nil {
		return ""
	}
	if n == Any {
		return "„any“ gilt für jede Adresse im Internet"
	}
	if p, err := netip.ParsePrefix(n); err == nil {
		if p.Bits() == 0 {
			return n + " gilt für jede Adresse im Internet"
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return n + " ist ein sehr großes Netz"
		}
	}
	return ""
}
