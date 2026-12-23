package sites

import (
	"net/netip"
	"strings"
	"testing"

	"caddyevolved/internal/ipspec"
)

func TestFirewallIPNotation(t *testing.T) {
	f := Firewall{Enabled: true, Allow: []string{"192.168.10.*", "LAN", "home"}, Block: []string{"203.0.113.*", "198.51.100.7"}, NeverBan: []string{"ssh-sessions", "10.*"}}
	f.Normalize()
	if strings.Join(f.Allow, " ") != "192.168.10.0/24 lan home" || strings.Join(f.Block, " ") != "203.0.113.0/24 198.51.100.7" || strings.Join(f.NeverBan, " ") != "ssh-sessions 10.0.0.0/8" {
		t.Fatalf("Normalize: %v %v %v", f.Allow, f.Block, f.NeverBan)
	}
	if p := f.validate(); len(p) != 0 {
		t.Fatalf("validate: %v", p)
	}
	for _, bad := range []Firewall{
		{Block: []string{"any"}},
		{Block: []string{"lan"}},
		{Block: []string{"private_ranges"}},
		{Allow: []string{"ssh-sessions"}},
		{NeverBan: []string{"any"}},
		{Allow: []string{"10.*.5.*"}},
	} {
		bad.Normalize()
		if len(bad.validate()) == 0 {
			t.Errorf("ohne Fehler: %+v", bad)
		}
	}
}

func TestFirewallRendersNeverBanAndAliases(t *testing.T) {
	o := Options{
		Global: Global{Firewall: Firewall{Enabled: true, Allow: []string{"lan"}, Block: []string{"203.0.113.0/24"}, BlockCountries: []string{"CN"}}},
		Caps:   Caps{Geo: true}, GeoDB: "/geo.mmdb",
		NeverBan: []string{"192.0.2.7", "2001:db8:932e:f900::/64"},
		IPEnv:    ipspec.Env{LAN: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}},
	}
	out := RenderFirewall(o)
	if !strings.Contains(out, "@cev_fw_ip {\n\tclient_ip 203.0.113.0/24\n\tnot client_ip 192.168.10.0/24 192.0.2.7 2001:db8:932e:f900::/64\n}") {
		t.Errorf("IP-Sperre ohne Never-Ban-Ausnahme:\n%s", out)
	}
	if !strings.Contains(out, "not client_ip private_ranges 192.168.10.0/24 192.0.2.7 2001:db8:932e:f900::/64") {
		t.Errorf("Ländersperre ohne Never-Ban-Ausnahme:\n%s", out)
	}
	// home not known yet: the allowlist admits nobody, the file stays valid.
	o.Global.Firewall.Allow = []string{"home"}
	o.NeverBan = nil
	if out := RenderFirewall(o); !strings.Contains(out, "not client_ip "+unmatchable+"\n") {
		t.Errorf("leeres Alias:\n%s", out)
	}
}

func TestACLWildcardAndPrivate(t *testing.T) {
	a := AccessList{ID: "x", Name: "X", Allow: []string{"private_ranges", "192.168.20.*"}}
	a.Normalize()
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := renderACL(a, "s", Options{}, false); !strings.Contains(out, "not client_ip private_ranges 192.168.20.0/24\n") {
		t.Errorf("ACL:\n%s", out)
	}
}
