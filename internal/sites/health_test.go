package sites

import (
	"strings"
	"testing"
)

func TestRenderHealthChecks(t *testing.T) {
	s := Site{ID: "vw", Domains: []string{"vault.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.5:8090"}, Enabled: true,
		HealthURI: "/alive", HealthInterval: "15s", HealthTimeout: "3s", FailDuration: "30s", MaxFails: 3}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderWith(s, nil, Options{})
	if !strings.Contains(out, "\t\thealth_uri /alive\n\t\thealth_interval 15s\n\t\thealth_timeout 3s\n\t\tfail_duration 30s\n\t\tmax_fails 3\n") {
		t.Errorf("Health-Optionen fehlen:\n%s", out)
	}
	s.HealthInterval, s.MaxFails, s.FailDuration = "15 Sekunden", 3, ""
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "Prüf-Intervall") || !strings.Contains(err.Error(), "Zeitfenster") {
		t.Errorf("ungültige Werte angenommen: %v", err)
	}
}
