package sites

import (
	"strings"
	"testing"
)

func TestEdgeOnlyRender(t *testing.T) {
	s := Site{ID: "vw", Domains: []string{"vault.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.5:8090"}, Enabled: true}
	s.Normalize()
	if strings.Contains(RenderWith(s, nil, Options{}), "cev_edge_only") {
		t.Fatal("ohne Option gerendert")
	}
	s.EdgeOnly = &EdgeOnly{Enabled: true, Providers: []string{"cloudflare"}, Networks: []string{"10.8.0.0/24"}}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderWith(s, nil, Options{ProxyRanges: map[string][]string{"cloudflare": {"173.245.48.0/20"}}})
	for _, want := range []string{"not remote_ip 173.245.48.0/20 10.8.0.0/24 127.0.0.0/8", "192.168.0.0/16", "log_append cev_block edge-only\n\t\tabort"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt:\n%s", want, out)
		}
	}
	if strings.Index(out, "cev_edge_only") > strings.Index(out, "cev_hidden") {
		t.Error("Edge-Regel muss vor dem Dateischutz stehen")
	}
	if strings.Contains(out, "client_ip") {
		t.Error("darf nicht auf client_ip prüfen")
	}
	// Without downloaded ranges the built-in Cloudflare list is used.
	if out := RenderWith(s, nil, Options{}); !strings.Contains(out, "104.16.0.0/13") {
		t.Error("eingebaute Cloudflare-Liste fehlt")
	}
	s.EdgeOnly.NoLAN = true
	if out := RenderWith(s, nil, Options{}); strings.Contains(out, "192.168.0.0/16") {
		t.Error("LAN trotz NoLAN")
	}

	// Global default, site opts out.
	g := Global{EdgeOnly: EdgeOnly{Enabled: true, Networks: []string{"203.0.113.7"}}}
	g.Normalize()
	s.EdgeOnly = nil
	if out := RenderWith(s, nil, Options{Global: g}); !strings.Contains(out, "not remote_ip 203.0.113.7 ") {
		t.Errorf("global nicht angewendet:\n%s", out)
	}
	s.EdgeOnly = &EdgeOnly{Enabled: false}
	if strings.Contains(RenderWith(s, nil, Options{Global: g}), "cev_edge_only") {
		t.Error("Site-Abschaltung ignoriert")
	}

	bad := Site{ID: "x", Domains: []string{"x.example.com"}, Mode: ModeProxy, Upstreams: []string{"a:1"}, EdgeOnly: &EdgeOnly{Enabled: true, Providers: []string{"nope"}, Networks: []string{"kein-netz"}}}
	bad.Normalize()
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "kein-netz") {
		t.Errorf("%v", err)
	}
	bad.EdgeOnly = &EdgeOnly{Enabled: true}
	if err := bad.Validate(); err == nil {
		t.Error("leere Edge-Liste angenommen")
	}
}
