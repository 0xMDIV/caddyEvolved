package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/sites"
)

// Acceptance I5: a stopped backend shows up as an incident, on the public
// page without internals.
func TestStatusPage(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	add := func(x sites.Site) {
		x.TLS, x.Enabled = sites.TLSAuto, true
		if _, err := s.Sites.Upsert(t.Context(), x, true, s.siteCommit(&reloaded)); err != nil {
			t.Fatal(err)
		}
	}
	add(sites.Site{ID: "geheim", Domains: []string{"intern.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"10.1.2.3:80"}})
	add(sites.Site{ID: "status", Domains: []string{"status.example.com"}, Mode: sites.ModeStatus, Status: &sites.StatusPage{Entries: []sites.StatusEntry{{Site: "geheim", Name: "<Fotos>"}}}})
	file, _ := os.ReadFile(filepath.Join(s.Paths.SitesDir, "status.caddy"))
	if !strings.Contains(string(file), "/api/status-page?site=status") {
		t.Errorf("%s", file)
	}
	var fail error
	s.Backends.probe = func(context.Context, sites.Site, string) error { return fail }
	now := time.Now().Add(-10 * time.Minute)
	step := func(n int) {
		for range n {
			list, _ := s.Sites.List()
			s.Backends.check(t.Context(), list)
			now = now.Add(20 * time.Second)
			s.recordUptime(list, now)
		}
	}
	if _, b := func() (int, string) {
		req := httptest.NewRequest("GET", "/api/status-page?site=status", nil)
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("Accept-Language", "de")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}(); strings.Contains(b, "Alle Dienste laufen") {
		t.Error("ohne Prüfung schon alles gut gemeldet")
	}
	step(5)
	fail = errors.New("connection refused")
	step(5)
	page := func(site, remote string) (int, string) {
		req := httptest.NewRequest("GET", "/api/status-page?site="+site, nil)
		req.RemoteAddr = remote
		req.Header.Set("Accept-Language", "de")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	c, b := page("status", "127.0.0.1:1")
	if c != 200 || !strings.Contains(b, "1 Dienst gestört") || !strings.Contains(b, "&lt;Fotos&gt;: seit") {
		t.Errorf("%d %s", c, b)
	}
	fail = nil
	step(5)
	c, b = page("status", "127.0.0.1:1")
	if c != 200 || !strings.Contains(b, "Alle Dienste laufen") || strings.Contains(b, "seit") {
		t.Errorf("%d %s", c, b)
	}
	for _, secret := range []string{"geheim", "intern.example.com", "10.1.2.3", "refused"} {
		if strings.Contains(b, secret) {
			t.Errorf("öffentliche Seite verrät %q", secret)
		}
	}
	if r := s.uptime.Get("geheim", now); len(r.Incidents) != 1 || r.Incidents[0].End.IsZero() || !strings.Contains(r.Incidents[0].Error, "refused") {
		t.Errorf("%+v", r.Incidents)
	}
	if c, _ := page("geheim", "127.0.0.1:1"); c != 404 {
		t.Errorf("andere Site: %d", c)
	}
	if c, _ := page("status", "198.51.100.1:1"); c != 403 {
		t.Errorf("nicht über caddy: %d", c)
	}
}

func TestScheduleSwitchesSite(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	now := time.Now()
	closed := &sites.Schedule{Windows: []sites.Window{{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: now.Add(2 * time.Hour).Format("15:04"), To: now.Add(3 * time.Hour).Format("15:04")}}}
	s.Sites.SetOptions(s.siteOptions())
	if _, err := s.Sites.Upsert(t.Context(), sites.Site{ID: "a", Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"x:1"}, TLS: sites.TLSAuto, Enabled: true, Schedule: closed}, true, s.siteCommit(&reloaded)); err != nil {
		t.Fatal(err)
	}
	file := func() string { b, _ := os.ReadFile(filepath.Join(s.Paths.SitesDir, "a.caddy")); return string(b) }
	if !strings.Contains(file(), "@cev_closed") {
		t.Fatal(file())
	}
	list, _ := s.Sites.List()
	if n := closedSites(list, now)["a"]; n.Sub(now) < time.Hour || n.Sub(now) > 2*time.Hour {
		t.Errorf("nächste Öffnung %s", n)
	}
	if s.scheduleState(now) == s.scheduleState(now.Add(150*time.Minute)) {
		t.Error("Wechsel nicht erkannt")
	}
	o := s.siteOptions()
	o.Now = now.Add(150 * time.Minute)
	s.Sites.SetOptions(o)
	if !s.Sites.NeedsSync() {
		t.Fatal("kein Abgleich nötig")
	}
	if err := s.Sites.Sync(t.Context(), s.siteCommit(&reloaded)); err != nil || strings.Contains(file(), "@cev_closed") {
		t.Error(err, file())
	}
}
