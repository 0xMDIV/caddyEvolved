//go:build integration

package sites

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestIntegrationVaultwardenEndToEnd runs the generated vaultwarden site in a
// real caddy (WAF, defender, firewall, admin block) in front of a fake
// Vaultwarden and sends what the Bitwarden apps send – from an address that
// is not on the allowlist, without any CDN/trusted proxy in between.
func TestIntegrationVaultwardenEndToEnd(t *testing.T) {
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) { vaultwardenE2E(t, bin) })
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func vaultwardenE2E(t *testing.T, bin string) {
	hits := map[string]int{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.Method+" "+r.URL.Path]++
		if r.Header.Get("Upgrade") == "websocket" {
			hj, _ := w.(http.Hijacker)
			c, buf, _ := hj.Hijack()
			buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
			buf.Flush()
			time.Sleep(time.Second) // keep the socket open like a live hub
			c.Close()
			return
		}
		if r.URL.Path == "/api/accounts/profile" && r.Method == http.MethodPut {
			w.WriteHeader(401) // like Vaultwarden without a token
			return
		}
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	dir := t.TempDir()
	port := freePort(t)
	opt := goldenOptions()
	opt.Global.Firewall.BlockCountries = nil
	// With the user-agent blocks on, the Bitwarden apps must still pass.
	opt.Global.Firewall.BlockScannerAgents = true
	opt.Global.Firewall.BlockAICrawlerAgents = true
	opt.Caps.Geo = false
	opt.AccessLog = filepath.Join(dir, "access.log")
	opt.FirewallPath = filepath.Join(dir, "firewall.caddy")
	os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
	vw := goldenSites()["vaultwarden"].site
	vw.TLS = TLSOff
	vw.Upstreams = []string{strings.TrimPrefix(backend.URL, "http://")}
	vw.Normalize()
	if err := vw.Validate(); err != nil {
		t.Fatal(err)
	}
	snippet := RenderWith(vw, nil, opt)
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte(fmt.Sprintf("{\n\tadmin off\n\thttp_port %d\n\tskip_install_trust\n}\n\n%s", port, snippet)), 0o644)
	cmd := exec.Command(bin, "run", "--config", cfg, "--adapter", "caddyfile")
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
	logf, _ := os.Create(filepath.Join(dir, "caddy.out"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			out, _ := os.ReadFile(filepath.Join(dir, "caddy.out"))
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, "notifications") || strings.Contains(l, "error") {
					t.Logf("caddy: %s", tailStr(l, 700))
				}
			}
		}
	}()
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		if i > 200 {
			t.Fatal("caddy startet nicht")
		}
		time.Sleep(100 * time.Millisecond)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	do := func(method, path, ctype, body string) int {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		req.Host = "vault.example.com"
		req.Header.Set("User-Agent", "Bitwarden_Mobile/2026.12.0 (Android 15; SDK 35; Model Pixel 8)")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Device-Type", "0")
		req.Header.Set("Bitwarden-Client-Name", "mobile")
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	login := url.Values{
		"grant_type": {"password"}, "username": {"user@example.com"},
		"password": {"Zm9vYmFyYmF6cXV4K2hhc2gvbWFzdGVyPT0rL2FiYw=="}, // master password hash, base64
		"scope":    {"api offline_access"}, "client_id": {"mobile"}, "deviceType": {"0"},
		"deviceIdentifier": {"6b1c1a2e-7f5c-4c9a-9a1e-0f2b7c3d4e5f"}, "deviceName": {"Pixel 8"},
	}.Encode()
	// Every field is client-side encrypted: "2.<iv>|<ciphertext>|<mac>" in base64.
	enc := func(n int) string {
		return "2." + strings.Repeat("q83vEjRWeJA=", 2) + "|" + strings.Repeat("U0VDUkVUK2RhdGEvMTIzNA==", n) + "|" + "bWFjK3RhZy9hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="
	}
	cipher := fmt.Sprintf(`{"type":1,"organizationId":null,"folderId":null,"name":%q,"notes":%q,"favorite":false,"reprompt":0,"login":{"username":%q,"password":%q,"totp":null,"uris":[{"uri":%q,"match":null}]},"fields":[{"type":0,"name":%q,"value":%q}],"passwordHistory":[],"lastKnownRevisionDate":"2026-12-20T10:00:00.000Z"}`,
		enc(1), enc(8), enc(1), enc(2), enc(3), enc(1), enc(1))
	allowed := []struct {
		method, path, ctype, body string
		want                      int
	}{
		{"GET", "/api/config", "", "", 200},
		{"GET", "/alive", "", "", 200},
		{"POST", "/identity/accounts/prelogin", "application/json", `{"email":"user@example.com"}`, 200},
		{"POST", "/identity/connect/token", "application/x-www-form-urlencoded; charset=utf-8", login, 200},
		{"GET", "/api/sync?excludeDomains=true", "", "", 200},
		{"POST", "/api/ciphers", "application/json; charset=utf-8", cipher, 200},
		{"PUT", "/api/ciphers/1c2d3e4f-0000-4000-8000-000000000001", "application/json; charset=utf-8", cipher, 200},
		{"DELETE", "/api/ciphers/1c2d3e4f-0000-4000-8000-000000000001", "", "", 200},
		{"PATCH", "/api/devices/identifier/6b1c1a2e/token", "application/json", `{"pushToken":"abc:def"}`, 200},
		{"PUT", "/api/accounts/profile", "application/json", `{"name":"Nils","culture":"de-DE"}`, 401},
		{"OPTIONS", "/api/sync", "", "", 200},
		{"HEAD", "/", "", "", 200},
	}
	for _, c := range allowed {
		if got := do(c.method, c.path, c.ctype, c.body); got != c.want {
			t.Errorf("%s %s: %d, erwartet %d (Vaultwarden-Anfrage darf nicht geblockt werden)", c.method, c.path, got, c.want)
		}
	}
	// WebSocket for live sync (notifications hub).
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /notifications/hub?access_token=abc HTTP/1.1\r\nHost: vault.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Bitwarden_Mobile/2026.12.0\r\n\r\n")
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	status, rerr := bufio.NewReader(conn).ReadString('\n')
	if rerr != nil {
		t.Logf("WebSocket lesen: %v", rerr)
	}
	conn.Close()
	if !strings.Contains(status, " 101 ") && corazaVersion(bin) == "v2.0.0" {
		t.Logf("coraza-caddy v2.0.0 reicht WebSocket-Upgrades nicht durch (Fehler des alten Plugins) – für Vaultwarden-Live-Sync neueres coraza-caddy bauen")
	} else if !strings.Contains(status, " 101 ") {
		time.Sleep(300 * time.Millisecond)
		alog, _ := os.ReadFile(opt.AccessLog)
		for _, l := range strings.Split(string(alog), "\n") {
			if strings.Contains(l, "notifications") {
				t.Logf("access: %s", tailStr(l, 400))
			}
		}
		t.Errorf("WebSocket /notifications/hub: %q, erwartet 101", strings.TrimSpace(status))
	}

	for ua, want := range map[string]int{"sqlmap/1.8#stable (https://sqlmap.org)": 403, "Mozilla/5.0 (compatible; GPTBot/1.2)": 403} {
		req, _ := http.NewRequest("GET", base+"/api/config", nil)
		req.Host = "vault.example.com"
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("User-Agent %q: %d, erwartet %d", ua, resp.StatusCode, want)
		}
	}
	refused := []struct{ method, path, why string }{
		{"PROPFIND", "/", "Methode nicht erlaubt"},
		{"GET", "/api/config?id=1'%20OR%20'1'='1", "SQL-Injection"},
		{"GET", "/admin", "Admin-Sperre (extra)"},
		{"GET", "/.env", "geschützte Datei"},
	}
	for _, c := range refused {
		if got := do(c.method, c.path, "", ""); got != 403 && got != 404 {
			t.Errorf("%s %s (%s): %d, erwartet 403/404", c.method, c.path, c.why, got)
		}
	}
	for _, p := range []string{"GET /admin", "GET /.env", "PROPFIND /"} {
		if hits[p] > 0 {
			t.Errorf("%s hat das Backend erreicht", p)
		}
	}
}

func tailStr(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// corazaVersion is the coraza-caddy version in the binary ("" if absent).
func corazaVersion(bin string) string {
	out, _ := exec.Command(bin, "list-modules", "--versions").Output()
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "http.handlers.waf" {
			return f[1]
		}
	}
	return ""
}
