package api

import (
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/neverban"
	"caddyevolved/internal/sites"
)

// On 127.0.0.1 the panel speaks plain HTTP: caddy must ask it that way.
func TestCFAccessBaseFollowsBind(t *testing.T) {
	s, _ := presetServer(t)
	s.Port, s.Insecure = 8484, false
	for bind, want := range map[string]string{"127.0.0.1": "http://127.0.0.1:8484", "0.0.0.0": "https://127.0.0.1:8484", "192.168.1.5": "https://192.168.1.5:8484"} {
		s.Bind = bind
		if got := s.cfAccessBase(); got != want {
			t.Errorf("%s: %s, erwartet %s", bind, got, want)
		}
	}
}

// One address that keeps attacking stays one address: its /24 is not banned.
func TestDefenseCountsAddressesOnce(t *testing.T) {
	s, _ := agentServer(t, agentConfig{Level: AgentObserve, ProactiveDefense: true, Defense: defenseConfig{PerIPPerMin: 100, DeniedPerIPPerMin: 20, NetIPs: 3, BanMinutes: 60}})
	// The first ban starts an asynchronous report. Let it finish writing
	// before the test server's temporary directory is removed.
	t.Cleanup(func() {
		st := s.agentStateOf()
		deadline := time.Now().Add(10 * time.Second)
		for {
			st.mu.Lock()
			busy := st.busy
			st.mu.Unlock()
			if !busy {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("defense report did not finish")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	now := time.Now().Truncate(time.Minute)
	s.defenseTick(t.Context(), now)
	for i := range 5 {
		s.defense.mu.Lock()
		s.defense.minute, s.defense.perIP = 0, map[string]*ipCount{} // the next minute
		s.defense.mu.Unlock()
		for range 120 {
			s.defenseObserve(accesslog.Entry{TS: time.Now(), IP: "203.0.113.50", Host: "a", Method: "GET", URI: "/", Status: 200})
		}
		s.defenseTick(t.Context(), now.Add(time.Duration(i)*time.Minute))
	}
	if l := s.Bans.List(); len(l) != 1 || l[0].IP != "203.0.113.50" {
		t.Errorf("Sperren: %+v", l)
	}
	if inc := s.defense.incident; inc == nil || len(inc.Banned) != 1 {
		t.Errorf("Vorfall: %+v", inc)
	}
}

// Networks that hold a protected or allowed address stay out of Cloudflare.
func TestCFMirrorKeepsProtectedNetworksOut(t *testing.T) {
	s, _ := presetServer(t)
	s.NeverBan = neverban.New(nil)
	g := s.loadGlobal()
	g.Firewall = sites.Firewall{Enabled: true, NeverBan: []string{"198.51.100.77"}, Allow: []string{"203.0.113.9"}, Block: []string{"198.51.100.0/24", "203.0.113.0/24", "45.155.206.0/24"}}
	g.Normalize()
	if _, err := s.applyGlobal(t.Context(), g, "test"); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(s.cfMirrorEntries(100)); got != "[45.155.206.0/24]" {
		t.Error(got)
	}
}

// A revoked guest whose site file could not be written is no success.
func TestRevokeReportsFailedSync(t *testing.T) {
	s, tok := presetServer(t)
	call := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if c, b := call("POST", "/api/sites", `{"domains":["a.example.com"],"mode":"proxy","upstreams":["127.0.0.1:1"],"tls":"auto","enabled":true}`); c != 201 {
		t.Fatal(c, b)
	}
	link, _, err := s.guestStore().Create("a-example-com", "", 2, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.syncGuests(t.Context(), "Test")
	os.Rename(s.Paths.CaddyBin, s.Paths.CaddyBin+".weg") // caddy refuses everything
	if c, b := call("DELETE", "/api/guests/"+link.ID, ""); c < 400 {
		t.Errorf("Widerruf ohne Wirkung meldet Erfolg: %d %s", c, b)
	}
	file := func() string { b, _ := os.ReadFile(s.Paths.SitesDir + "/a-example-com.caddy"); return string(b) }
	if !strings.Contains(file(), sites.GuestPath) {
		t.Fatal("Test prüft nichts: Site schon ohne Gast-Link")
	}
	os.Rename(s.Paths.CaddyBin+".weg", s.Paths.CaddyBin)
	s.retryResync(t.Context())
	if strings.Contains(file(), sites.GuestPath) {
		t.Error("Widerruf nicht nachgeholt")
	}
}

// A damaged global.json never turns the firewall off.
func TestDamagedGlobalKeepsFirewall(t *testing.T) {
	s, _ := presetServer(t)
	g := s.loadGlobal()
	g.Firewall = sites.Firewall{Enabled: true, Block: []string{"45.155.206.0/24"}}
	g.Normalize()
	if _, err := s.applyGlobal(t.Context(), g, "test"); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{"", `{"firewall":{"ena`} {
		os.WriteFile(s.globalFile(), []byte(broken), 0o644)
		if !s.loadGlobal().Firewall.Enabled {
			t.Errorf("%q: Firewall aus", broken)
		}
	}
	// After a restart nothing good is known: change nothing instead.
	s2 := New(&Server{Paths: s.Paths, Auth: s.Auth, Runner: s.Runner, Events: s.Events, Insecure: true, Bind: "127.0.0.1"})
	s2.Sites.SetOptions(s2.siteOptions())
	var reloaded bool
	if _, err := s2.Sites.Upsert(t.Context(), sites.Site{Domains: []string{"b.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: "auto", Enabled: true}, true, s2.siteCommit(&reloaded)); err == nil {
		t.Error("Site gespeichert, Firewall dabei verloren")
	}
	if _, err := s2.applyGlobal(t.Context(), sites.Global{}, "test"); err == nil {
		t.Error("Optionen gespeichert, Firewall dabei verloren")
	}
}
