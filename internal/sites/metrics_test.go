package sites

import (
	"strings"
	"testing"
)

func TestMetricsRenderAndValidate(t *testing.T) {
	var g Global
	g.Normalize()
	if out := RenderMetricsSite(Options{Global: g}); out != "" || strings.Contains(RenderGlobal(Options{Global: g}), "metrics") {
		t.Fatal("Metriken ohne Einschalten gerendert")
	}
	g.Metrics.Enabled = true
	g.Normalize()
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderGlobal(Options{Global: g}), "metrics {\n\tper_host\n}\n") {
		t.Error("per_host fehlt")
	}
	site := RenderMetricsSite(Options{Global: g})
	for _, want := range []string{"http://:9180 {", "remote_ip 127.0.0.0/8 ::1/128 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7", "metrics /metrics", "respond 403"} {
		if !strings.Contains(site, want) {
			t.Errorf("%q fehlt:\n%s", want, site)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "8.0.0.0/8", "::/0"} {
		g.Metrics.Allow = []string{bad}
		if err := g.Validate(); err == nil {
			t.Errorf("%s angenommen", bad)
		}
	}
	g.Metrics.Allow = []string{"203.0.113.7", "198.51.100.0/24"}
	if err := g.Validate(); err != nil {
		t.Errorf("einzelner Host abgelehnt: %v", err)
	}
	g.Metrics.Port = 2019
	if err := g.Validate(); err == nil {
		t.Error("Port 2019 angenommen")
	}
}
