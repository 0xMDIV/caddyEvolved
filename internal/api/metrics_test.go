package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
)

func TestMetricsEndpoint(t *testing.T) {
	s, _ := presetServer(t)
	s.metrics.observe(accesslog.Entry{TS: time.Now(), Host: "vault.example.com:443", Status: 200})
	s.metrics.observe(accesslog.Entry{TS: time.Now(), Host: "vault.example.com", Status: 403, Block: "firewall-list", Country: "CN"})
	s.metrics.observe(accesslog.Entry{TS: time.Now(), Host: "vault.example.com", Status: 403, Block: `a"b`})
	s.Backends.apply("vw", []UpstreamState{{Address: "10.0.0.5:8090", Up: true}})
	rec := httptest.NewRecorder()
	s.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{
		"# TYPE cev_requests_total counter",
		`cev_requests_total{site="vault.example.com",class="2xx"} 1`,
		`cev_requests_total{site="vault.example.com",class="4xx"} 2`,
		`cev_blocked_total{reason="firewall-list",site="vault.example.com"} 1`,
		`cev_blocked_total{reason="a\"b",site="vault.example.com"} 1`,
		`cev_blocked_country_total{country="CN"} 1`,
		`cev_backend_up{site="vw",upstream="10.0.0.5:8090"} 1`,
		"cev_build_info{",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ip=") {
		t.Error("IP als Label")
	}
}

// /metrics needs a login or token like the rest of the API.
func TestMetricsNeedsAuth(t *testing.T) {
	s, _ := presetServer(t)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("ohne Token: %d", rec.Code)
	}
}
