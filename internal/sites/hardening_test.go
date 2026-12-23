package sites

import (
	"strings"
	"testing"
)

func TestHardeningRender(t *testing.T) {
	if out := RenderGlobal(Options{}); strings.Contains(out, "servers") {
		t.Errorf("aus rendert servers:\n%s", out)
	}
	g := Global{Hardening: Hardening{Enabled: true, StrictSNIHost: true, NoHTTP3: true}}
	g.Normalize()
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderGlobal(Options{Global: g})
	want := "servers {\n\ttimeouts {\n\t\tread_header 10s\n\t\tidle 2m\n\t}\n\tmax_header_size 32KiB\n\tstrict_sni_host on\n\tprotocols h1 h2\n}\n"
	if !strings.Contains(out, want) {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
	// Together with trusted proxies: one servers block.
	g.RealIP.Proxies = []string{"10.0.0.1"}
	g.Hardening.ReadBody = "5m"
	out = RenderGlobal(Options{Global: g})
	if strings.Count(out, "servers {") != 1 || !strings.Contains(out, "trusted_proxies static 10.0.0.1\n") || !strings.Contains(out, "\t\tread_body 5m\n") {
		t.Errorf("gemeinsamer Block:\n%s", out)
	}
	for _, bad := range []Hardening{{Enabled: true, ReadHeader: "0s"}, {Enabled: true, Idle: "x"}, {Enabled: true, MaxHeaderKB: 2}} {
		g := Global{Hardening: bad}
		g.Normalize()
		if g.Validate() == nil {
			t.Errorf("gültig: %+v", bad)
		}
	}
}
