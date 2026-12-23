package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceAPI(t *testing.T) {
	s, tok := presetServer(t)
	call := func(path, body string) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code
	}
	const id, path = "a-example-com", "/api/sites/a-example-com/maintenance"
	if c := call("/api/sites", `{"domains":["a.example.com"],"mode":"proxy","upstreams":["127.0.0.1:1"],"tls":"auto","enabled":true}`); c != 201 {
		t.Fatal(c)
	}
	file := func() string {
		b, _ := os.ReadFile(filepath.Join(s.Sites.Dir(), id+".caddy"))
		return string(b)
	}
	if c := call(path, `{"enabled":true,"text":"Umzug","minutes":60,"auto":true}`); c != 200 || !strings.Contains(file(), "Umzug") || !strings.Contains(file(), "@cev_maintenance") {
		t.Fatalf("%d\n%s", c, file())
	}
	s.endMaintenance(t.Context(), time.Now())
	if x, _ := s.Sites.Get(id); !x.Maintenance.Enabled {
		t.Error("zu früh beendet")
	}
	s.endMaintenance(t.Context(), time.Now().Add(61*time.Minute))
	x, _ := s.Sites.Get(id)
	if m := x.Maintenance; m == nil || m.Enabled || !m.Until.IsZero() || m.Text != "Umzug" || !m.Auto || strings.Contains(file(), "@cev_maintenance") {
		t.Errorf("nach dem Ende: %+v", x.Maintenance)
	}
	if c := call("/api/sites/fehlt/maintenance", `{"enabled":true}`); c != 404 {
		t.Errorf("fehlende Site: %d", c)
	}
	if c := call(path, `{"enabled":true,"minutes":-1}`); c != 400 {
		t.Errorf("minutes -1: %d", c)
	}
}
