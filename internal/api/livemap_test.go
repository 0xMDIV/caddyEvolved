package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/analytics"
)

func TestAnalyticsMap(t *testing.T) {
	s, _ := presetServer(t)
	s.Analytics = analytics.New("")
	line := func(country string, status int, age time.Duration) {
		s.Analytics.Ingest(fmt.Appendf(nil, `{"ts":%d,"msg":"handled request","status":%d,"cev_country":%q,"cev_country_src":"cdn-header","request":{"client_ip":"203.0.113.5","method":"GET","host":"a.example.com","uri":"/"}}`,
			time.Now().Add(-age).Unix(), status, country))
	}
	line("DE", 200, 2*time.Hour)
	line("FR", 200, time.Minute)
	line("US", 429, 0)
	rec := httptest.NewRecorder()
	s.handleAnalyticsMap(rec, httptest.NewRequest("GET", "/", nil))
	var r struct {
		Requests []livePoint
		Geo      bool
	}
	json.Unmarshal(rec.Body.Bytes(), &r)
	if len(r.Requests) != 2 || r.Requests[0].Country != "FR" || r.Requests[1].Block != accesslog.BlockRateLimit || !r.Geo {
		t.Errorf("%s", rec.Body)
	}
}

// The map must work without any outside service.
func TestWorldMapData(t *testing.T) {
	b, err := os.ReadFile("../../ui/src/worldmap.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Shapes map[string]string
		Points map[string][2]float64
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, c := range strings.Fields("DE FR US CN BR NO XK GB TW") {
		if m.Shapes[c] == "" {
			t.Errorf("%s fehlt", c)
		}
	}
	for _, c := range strings.Fields("SG MT HK LI") {
		if _, ok := m.Points[c]; !ok {
			t.Errorf("%s fehlt als Punkt", c)
		}
	}
}
