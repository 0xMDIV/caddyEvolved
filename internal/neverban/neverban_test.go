package neverban

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

type fakeDet struct{ home []netip.Prefix }

func p(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func (fakeDet) Local() (server, lan, gw []netip.Prefix) {
	return p("192.168.10.28/32"), p("192.168.10.0/24"), p("192.168.10.1/32")
}
func (f fakeDet) Home(context.Context) []netip.Prefix { return f.home }
func (fakeDet) SSH() []netip.Prefix                   { return p("198.51.100.22/32") }

func TestGuardProtectsAndRecords(t *testing.T) {
	g := New(fakeDet{home: p("203.0.113.7/32", "2001:db8:932e:f900::/64")})
	changes := 0
	g.OnStableChange(func() { changes++ })
	g.Refresh(context.Background(), true)
	g.SetManual([]string{"192.0.2.*"})
	g.SeenWebUI("198.51.100.80")
	for ip, want := range map[string]string{
		"203.0.113.7":               WhyHome,
		"2001:db8:932e:f900::abcd": WhyHome,
		"2001:db8:932e:f900::/64":  WhyHome,
		"192.168.10.55":             WhyLAN,
		"192.168.10.28":             WhyServer,
		"198.51.100.22":             WhySSH,
		"198.51.100.80":             WhyWebUI,
		"192.0.2.9":                 WhyManual,
		"8.8.8.8":                   "",
	} {
		why, hit := g.Check(ip)
		if why != want || hit != (want != "") {
			t.Errorf("Check(%s) = %q %v, wollen %q", ip, why, hit, want)
		}
	}
	if why, ok := g.Refuse("203.0.113.7", "autoban", "trap"); !ok || why != WhyHome {
		t.Fatal("Refuse sperrt die eigene Adresse nicht aus")
	}
	if _, ok := g.Refuse("8.8.8.8", "autoban", "trap"); ok {
		t.Fatal("fremde Adresse verhindert")
	}
	if l := g.PreventedList(); len(l) != 1 || l[0].IP != "203.0.113.7" || l[0].Why != WhyHome {
		t.Fatalf("Protokoll: %+v", l)
	}
	if changes != 1 {
		t.Errorf("Änderungen: %d", changes)
	}
	// A failed lookup keeps the last home address.
	g.det = fakeDet{}
	g.Refresh(context.Background(), true)
	if _, hit := g.Check("203.0.113.7"); !hit || changes != 1 {
		t.Errorf("home nach fehlgeschlagener Abfrage vergessen (changes %d)", changes)
	}
	// Only the IPv4 lookup failed: the /64 comes from the interface.
	g.det = fakeDet{home: p("2001:db8:932e:f900::/64")}
	g.Refresh(context.Background(), true)
	if _, hit := g.Check("203.0.113.7"); !hit || changes != 1 {
		t.Errorf("IPv4 nach fehlgeschlagener Abfrage vergessen (changes %d)", changes)
	}
	st := g.StableRanges()
	for _, x := range st {
		if x == "198.51.100.22" || x == "198.51.100.80" {
			t.Errorf("Sitzungen gehören nicht in die Firewall-Datei: %v", st)
		}
	}
	if len(st) != 6 {
		t.Errorf("StableRanges = %v", st)
	}
}

func TestSSHFromProc(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "net"), 0o755)
	// 192.168.10.28:22 <- 192.168.10.5:51000 established; a listening
	// socket and a connection to port 443 are ignored.
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(
		"  sl  local_address rem_address   st\n"+
			"   0: 1C0AA8C0:0016 050AA8C0:C738 01 0\n"+
			"   1: 00000000:0016 00000000:0000 0A 0\n"+
			"   2: 1C0AA8C0:01BB 090AA8C0:C739 01 0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "net", "route"), []byte(
		"Iface	Destination	Gateway 	Flags\n"+
			"eth0	00000000	010AA8C0	0003\n"), 0o644)
	s := System{Proc: dir}
	got := s.SSH()
	if len(got) != 1 || got[0].String() != "192.168.10.5/32" {
		t.Errorf("SSH = %v", got)
	}
	if gw := s.gateways(); len(gw) != 1 || gw[0].String() != "192.168.10.1/32" {
		t.Errorf("Gateway = %v", gw)
	}
}
