package ipspec

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func pp(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

var env = Env{
	Server: pp("192.168.10.28/32", "2001:db8:932e:f900::28/128"),
	LAN:    pp("192.168.10.0/24", "fd00:1::/64"),
	Home:   pp("203.0.113.7/32", "2001:db8:932e:f900::/64"),
	SSH:    pp("192.168.10.5/32"),
}

func strs(p []netip.Prefix) string {
	var s []string
	for _, x := range p {
		s = append(s, x.String())
	}
	return strings.Join(s, " ")
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.10.*":    "192.168.10.0/24",
		"10.*.*.*":        "10.0.0.0/8",
		"10.*":            "10.0.0.0/8",
		" LAN ":           "lan",
		"*":               "any",
		"Any":             "any",
		"1.2.3.4":         "1.2.3.4",
		"192.168.10.7/24": "192.168.10.0/24",
		"2A02:8108::/32":  "2001:db8::/32",
		"::ffff:1.2.3.4":  "1.2.3.4",
		"ssh-session":     "ssh-sessions",
		"private_ranges":  "private",
	} {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; wollen %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "10.*.5.*", "300.1.1.1", "1.2.3.4/40", "example.com", "*.*.*.*.*", "192.168.*.1", "lan;rm"} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) ohne Fehler", bad)
		}
	}
}

func TestExpand(t *testing.T) {
	for in, want := range map[string]string{
		"lan":          "192.168.10.0/24 fd00:1::/64",
		"server":       "192.168.10.28/32 2001:db8:932e:f900::28/128",
		"home":         "203.0.113.7/32 2001:db8:932e:f900::/64",
		"ssh-sessions": "192.168.10.5/32",
		"any":          "0.0.0.0/0 ::/0",
		"192.168.10.*": "192.168.10.0/24",
		"1.2.3.4":      "1.2.3.4/32",
	} {
		got, err := Expand(in, env)
		if err != nil || strs(got) != want {
			t.Errorf("Expand(%q) = %q, %v; wollen %q", in, strs(got), err, want)
		}
	}
	if got, _ := Expand("private", env); !slices.Contains(got, netip.MustParsePrefix("fc00::/7")) || len(got) != 6 {
		t.Errorf("private = %s", strs(got))
	}
}

func TestRangesForCaddy(t *testing.T) {
	got := Ranges([]string{"lan", "1.2.3.4", "192.168.10.0/24", "home"}, env)
	want := "192.168.10.0/24 fd00:1::/64 1.2.3.4 203.0.113.7 2001:db8:932e:f900::/64"
	if strings.Join(got, " ") != want {
		t.Errorf("Ranges = %q", strings.Join(got, " "))
	}
	if got := Ranges([]string{"home"}, Env{}); len(got) != 0 {
		t.Errorf("unbekanntes home: %v", got)
	}
}

func TestContains(t *testing.T) {
	nets := pp("192.168.10.0/24", "2001:db8:932e:f900::/64")
	for ip, want := range map[string]bool{
		"192.168.10.99":               true,
		"::ffff:192.168.10.99":        true,
		"2001:db8:932e:f900:1:2:3:4": true,
		"2001:db8:932e:f901::1":      false,
		"8.8.8.8":                     false,
	} {
		if got := Contains(nets, ip); got != want {
			t.Errorf("Contains(%s) = %v", ip, got)
		}
	}
}

func TestDangerous(t *testing.T) {
	if Warning("any") == "" || Warning("0.0.0.0/0") == "" || Warning("::/0") == "" || Warning("10.0.0.0/4") == "" {
		t.Error("any/0.0.0.0/0/zu große Netze ohne Warnung")
	}
	if Warning("lan") != "" || Warning("192.168.10.0/24") != "" {
		t.Error("harmlose Eingabe mit Warnung")
	}
}
