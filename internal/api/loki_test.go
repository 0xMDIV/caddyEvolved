package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
)

func TestLokiPushLabelsAndAuth(t *testing.T) {
	var got map[string]any
	var auth, tenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/push" {
			w.WriteHeader(404)
			return
		}
		auth, tenant = r.Header.Get("Authorization"), r.Header.Get("X-Scope-OrgID")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	entries := []accesslog.Entry{
		{TS: time.Unix(1700000000, 0), Host: "vault.example.com", Status: 200, IP: "203.0.113.9"},
		{TS: time.Unix(1700000001, 0), Host: "vault.example.com", Status: 403, Block: "waf", IP: "198.51.100.4"},
		{TS: time.Unix(1700000002, 0), Host: "vault.example.com", Status: 200, IP: "203.0.113.10"},
	}
	l := LokiSettings{Enabled: true, URL: srv.URL + "/", Token: "tk", Tenant: "home"}
	if err := pushLoki(t.Context(), srv.Client(), l, entries); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tk" || tenant != "home" {
		t.Errorf("Header: %q %q", auth, tenant)
	}
	streams := got["streams"].([]any)
	if len(streams) != 2 {
		t.Fatalf("zwei Streams erwartet: %v", got)
	}
	raw, _ := json.Marshal(got)
	for _, st := range streams {
		lbl := st.(map[string]any)["stream"].(map[string]any)
		for k := range lbl {
			if k != "job" && k != "host" && k != "status" && k != "block" {
				t.Errorf("unerwartetes Label %s", k)
			}
		}
	}
	if !strings.Contains(string(raw), "203.0.113.9") {
		t.Error("IP fehlt in der Zeile")
	}
	l.User = "123"
	pushLoki(t.Context(), srv.Client(), l, entries[:1])
	if !strings.HasPrefix(auth, "Basic ") {
		t.Errorf("Basic Auth: %q", auth)
	}
}

func TestGrafanaFilesValid(t *testing.T) {
	data, err := grafanaFiles.ReadFile("grafana/caddyevolved-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Panels []struct {
			Targets []struct{ Expr string } `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(data, &d); err != nil || len(d.Panels) < 8 {
		t.Fatalf("Dashboard: %v %d", err, len(d.Panels))
	}
	// Every cev_ metric the dashboard uses is one the endpoint exports.
	s, _ := presetServer(t)
	out := s.renderMetrics()
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			for _, f := range strings.FieldsFunc(tg.Expr, func(r rune) bool { return !(r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
				if strings.HasPrefix(f, "cev_") && !strings.Contains(out, "# TYPE "+f+" ") {
					t.Errorf("Dashboard nutzt %s, Endpoint liefert es nicht", f)
				}
			}
		}
	}
}

func TestObservabilityTokenMasked(t *testing.T) {
	s, _ := presetServer(t)
	rec := httptest.NewRecorder()
	s.handleObservabilitySave(rec, httptest.NewRequest(http.MethodPut, "/api/observability", strings.NewReader(`{"loki":{"enabled":true,"url":"http://192.168.10.5:3100","token":"geheim"}}`)))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "geheim") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	s.handleObservabilitySave(rec, httptest.NewRequest(http.MethodPut, "/api/observability", strings.NewReader(`{"loki":{"enabled":true,"url":"http://192.168.10.5:3100","tokenSet":true}}`)))
	if s.loadObservability().Loki.Token != "geheim" {
		t.Error("Token verloren")
	}
	rec = httptest.NewRecorder()
	s.handleObservabilitySave(rec, httptest.NewRequest(http.MethodPut, "/api/observability", strings.NewReader(`{"loki":{"enabled":true,"url":"https://example.org","tokenSet":true}}`)))
	if rec.Code != 400 || s.loadObservability().Loki.URL == "https://example.org" {
		t.Fatal("token moved to another target")
	}
	rec = httptest.NewRecorder()
	s.handleObservabilitySave(rec, httptest.NewRequest(http.MethodPut, "/api/observability", strings.NewReader(`{"loki":{"enabled":true,"url":"ftp://x"}}`)))
	if rec.Code != 400 {
		t.Errorf("ungültige URL: %d", rec.Code)
	}
}
