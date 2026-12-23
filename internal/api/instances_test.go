package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/neverban"
)

// cookieServer accepts config changes and is called as a logged-in browser.
func cookieServer(t *testing.T) (*Server, func(method, path, body string) (int, map[string]any)) {
	t.Helper()
	s, _ := presetServer(t)
	s.NeverBan = neverban.New(testDetector{})
	s.Bans = autoban.Open(filepath.Join(t.TempDir(), "bans.json"))
	sess, err := s.Auth.Login("Sehr-Geheim-123!", "test", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess.ID})
		req.Header.Set(HeaderGate, "1")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
}

// twoInstances is this instance and another one behind self-signed TLS.
func twoInstances(t *testing.T) (here, there *Server, do, doThere func(method, path, body string) (int, map[string]any), srv *httptest.Server, token string) {
	t.Helper()
	here, do = cookieServer(t)
	there, doThere = cookieServer(t)
	token, _, err := there.Auth.CreateToken(auth.TokenSpec{Name: "x", Scope: auth.ScopeWrite})
	if err != nil {
		t.Fatal(err)
	}
	srv = httptest.NewTLSServer(there.Handler())
	t.Cleanup(srv.Close)
	return
}

func TestInstances(t *testing.T) {
	here, there, do, doThere, srv, token := twoInstances(t)
	body := func(extra string) string {
		return `{"name":"vServer","url":"` + srv.URL + `","token":"` + token + `"` + extra + `}`
	}
	// An unknown certificate is shown, nothing is stored.
	code, out := do("PUT", "/api/instances/vps", body(""))
	fp, _ := out["fingerprint"].(string)
	if code != 200 || out["ok"] != false || len(fp) != 64 || len(here.loadInstances()) != 0 {
		t.Fatalf("unbekanntes Zertifikat: %d %v", code, out)
	}
	if code, out = do("PUT", "/api/instances/vps", body(`,"fingerprint":"`+strings.Repeat("a", 64)+`"`)); code != http.StatusBadGateway {
		t.Fatalf("falscher Fingerabdruck: %d %v", code, out)
	}
	code, out = do("PUT", "/api/instances/vps", body(`,"fingerprint":"`+fp+`","shareBans":true,"shareLists":true`))
	if code != 200 || out["ok"] != true {
		t.Fatalf("speichern: %d %v", code, out)
	}
	code, out = do("GET", "/api/instances", "")
	i := out["instances"].([]any)[0].(map[string]any)
	if code != 200 || i["online"] != true || i["hasToken"] != true || i["token"] != nil {
		t.Fatalf("Übersicht: %d %v", code, i)
	}

	// Create a site over there, from here.
	site := `{"id":"neu","enabled":true,"domains":["neu.example.com"],"mode":"proxy","upstreams":["127.0.0.1:9"],"tls":"internal"}`
	if code, out = do("POST", "/api/instances/vps/api/sites", site); code/100 != 2 {
		t.Fatalf("Site: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(there.Paths.SitesDir, "neu.caddy")); err != nil {
		t.Error("Site fehlt drüben:", err)
	}
	if _, err := os.Stat(filepath.Join(here.Paths.SitesDir, "neu.caddy")); err == nil {
		t.Error("Site hier statt drüben angelegt")
	}
	for _, p := range []string{"login", "instances", "session", "x/../login", "mcp"} {
		if code, _ = do("POST", "/api/instances/vps/api/"+p, `{}`); code/100 == 2 || code == http.StatusUnauthorized {
			t.Errorf("%s durchgereicht: %d", p, code)
		}
	}

	// A token of this instance must not reach the others.
	own, _, _ := here.Auth.CreateToken(auth.TokenSpec{Name: "y", Scope: auth.ScopeWrite})
	if code, _ := tokenCall(here, own, "GET", "/api/instances/vps/api/sites", "127.0.0.1:1", "", ""); code != http.StatusForbidden {
		t.Errorf("API-Token darf Instanzen steuern: %d", code)
	}

	// The stored token does not follow to a new address.
	if code, _ = do("PUT", "/api/instances/vps", `{"name":"x","url":"https://192.0.2.1"}`); code != http.StatusBadRequest {
		t.Errorf("Token für neue Adresse übernommen: %d", code)
	}

	// Bans.
	on := `{"enabled":true,"block":["198.51.100.1"],"neverBan":["192.0.2.50"],"autoBan":{"enabled":true,"hours":24}}`
	for _, f := range []func(string, string, string) (int, map[string]any){do, doThere} {
		if code, out = f("PUT", "/api/firewall", on); code != 200 {
			t.Fatalf("Firewall: %d %v", code, out)
		}
	}
	here.Bans.OnBan(here.publishBan)
	there.Bans.OnBan(there.publishBan)
	if code, out = do("POST", "/api/firewall/bans", `{"ip":"203.0.113.7","hours":3}`); code != 200 {
		t.Fatalf("Sperre: %d %v", code, out)
	}
	go here.forwardBans(t.Context())
	deadline := time.Now().Add(2 * time.Second)
	for len(there.Bans.List()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	bans := there.Bans.List()
	if len(bans) != 1 || bans[0].IP != "203.0.113.7" || bans[0].Reason != reasonShared {
		t.Fatalf("Sperre drüben: %+v", bans)
	}
	select {
	case b := <-there.banQueue():
		t.Errorf("Sperre läuft im Kreis: %+v", b)
	case <-time.After(100 * time.Millisecond):
	}

	// Lists: own entries over there stay, removed ones go again.
	doThere("PUT", "/api/firewall", `{"enabled":true,"block":["198.51.100.99"],"autoBan":{"enabled":true,"hours":24}}`)
	if code, out = do("POST", "/api/instances/vps/sync", `{}`); code != 200 {
		t.Fatalf("Abgleich: %d %v", code, out)
	}
	f := there.loadGlobal().Firewall
	if !slices.Contains(f.Block, "198.51.100.1") || !slices.Contains(f.Block, "198.51.100.99") || !slices.ContainsFunc(f.NeverBan, func(x string) bool { return strings.HasPrefix(x, "192.0.2.50") }) || !f.AutoBan.Enabled {
		t.Fatalf("nach dem Abgleich: %+v", f)
	}
	do("PUT", "/api/firewall", `{"enabled":true,"autoBan":{"enabled":true,"hours":24}}`)
	do("POST", "/api/instances/vps/sync", `{}`)
	f = there.loadGlobal().Firewall
	if slices.Contains(f.Block, "198.51.100.1") || !slices.Contains(f.Block, "198.51.100.99") || len(f.NeverBan) != 0 {
		t.Fatalf("Zurücknehmen: %+v", f)
	}

	// Another certificate later: no connection, no token sent.
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("Anfrage trotz anderem Zertifikat") }))
	other.TLS = &tls.Config{}
	other.StartTLS()
	defer other.Close()
	bad, _ := here.instanceByID("vps")
	bad.URL, bad.Fingerprint = other.URL, strings.Repeat("b", 64)
	if err := bad.call(context.Background(), "GET", "/api/sites", nil, nil); err == nil {
		t.Error("fremdes Zertifikat angenommen")
	}
	if code, _ = do("DELETE", "/api/instances/vps", ""); code != 200 || len(here.loadInstances()) != 0 {
		t.Errorf("löschen: %d", code)
	}
}

func TestFirewallSaveWrapped(t *testing.T) {
	s, do := cookieServer(t)
	code, out := do("PUT", "/api/firewall", `{"firewall":{"enabled":true,"block":["198.51.100.1"]}}`)
	if f := s.loadGlobal().Firewall; code != 200 || !f.Enabled || len(f.Block) != 1 {
		t.Errorf("verpackt gespeichert: %d %v %+v", code, out, f)
	}
}
