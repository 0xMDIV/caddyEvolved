package api

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestAccess(t *testing.T) {
	s, tok := presetServer(t)
	call := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	const id = "a-example-com"
	if c, b := call("POST", "/api/sites", `{"domains":["a.example.com"],"mode":"proxy","upstreams":["127.0.0.1:1"],"tls":"auto","enabled":true}`); c != 201 {
		t.Fatal(c, b)
	}
	file := func() string {
		b, _ := os.ReadFile(filepath.Join(s.Paths.SitesDir, id+".caddy"))
		return string(b)
	}
	before := file()
	const spec = `{"site":"a-example-com","hours":2,"once":true,"validDays":1,"note":"Oma"}`
	if c, _ := call("POST", "/api/guests", spec); c != 403 {
		t.Errorf("API-Token darf Gast-Links erstellen: %d", c)
	}
	create := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		s.handleGuestCreate(rec, httptest.NewRequest("POST", "/api/guests", strings.NewReader(body)))
		var out struct{ URL string }
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.URL
	}
	for _, bad := range []string{`{"site":"a-example-com","hours":0,"validDays":1}`, `{"site":"a-example-com","hours":721,"validDays":1}`, `{"site":"a-example-com","hours":1,"validDays":31}`, `{"site":"fehlt","hours":1,"validDays":1}`} {
		if c, _ := create(bad); c < 400 {
			t.Errorf("%s: %d", bad, c)
		}
	}
	c, link := create(spec)
	if c != 201 || !strings.HasPrefix(link, "https://a.example.com/caddyevolved-guest?token=") {
		t.Fatal(c, link)
	}
	if !strings.Contains(file(), "/caddyevolved-guest") {
		t.Errorf("Site nimmt den Link nicht an:\n%s", file())
	}
	u, _ := url.Parse(link)
	visit := func(method, site, token, remote, ip string) int {
		req := httptest.NewRequest(method, "/api/guest?site="+site+"&token="+url.QueryEscape(token), nil)
		req.RemoteAddr = remote
		if ip != "" {
			req.Header.Set("X-Cev-Guest-Ip", ip)
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	token, local := u.Query().Get("token"), "127.0.0.1:9"
	for name, x := range map[string]struct {
		got, want int
	}{
		"nicht von caddy":       {visit("POST", id, token, "198.51.100.1:9", "198.51.100.7"), 403},
		"ohne Adresse":          {visit("POST", id, token, local, ""), 403},
		"falsches Token":        {visit("POST", id, "x", local, "198.51.100.7"), 404},
		"andere Site":           {visit("POST", "b", token, local, "198.51.100.7"), 404},
		"nur angesehen":         {visit("GET", id, token, local, "198.51.100.7"), 200},
		"LAN-Adresse":           {visit("POST", id, token, local, "192.168.1.5"), 409},
		"Cloudflare statt Gast": {visit("POST", id, token, local, "104.16.0.1"), 409},
	} {
		if x.got != x.want {
			t.Errorf("%s: %d, erwartet %d", name, x.got, x.want)
		}
	}
	if len(s.guestStore().Current().Nets) != 0 {
		t.Fatal("Zugang ohne Bestätigung")
	}
	if c := visit("POST", id, token, local, "198.51.100.7"); c != 200 {
		t.Fatal(c)
	}
	s.syncGuests(t.Context(), "Test")
	if c := visit("POST", id, token, local, "198.51.100.8"); c != 404 {
		t.Errorf("Einmal-Link zweimal: %d", c)
	}
	if n := s.guestStore().Current().Nets[id]; len(n) != 1 || n[0] != "198.51.100.7/32" {
		t.Errorf("%v", n)
	}
	_, grants := s.guestStore().List()
	if c, b := call("DELETE", "/api/guests/"+grants[0].ID, ""); c != 200 {
		t.Fatal(c, b)
	}
	if file() != before {
		t.Errorf("nach dem Widerruf bleibt etwas zurück:\n%s", file())
	}
	if c, b := call("GET", "/api/guests", ""); c != 200 || !strings.Contains(b, `"revoked":true`) || strings.Contains(b, token) {
		t.Error(c, b)
	}
}
