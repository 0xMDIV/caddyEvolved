//go:build integration

package sites

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIntegrationBodyLimitAndWAFAudit(t *testing.T) {
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Write([]byte("ok"))
			}))
			defer backend.Close()
			dir := t.TempDir()
			port := freePort(t)
			opt := Options{Caps: Caps{WAF: true}, WAFAuditLog: filepath.Join(dir, "waf-audit.log"), Global: Global{WAFAudit: true}}
			s := Site{ID: "b", Domains: []string{":" + fmt.Sprint(port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true, MaxBodyMB: 1,
				WAF: &WAF{Enabled: true, Mode: "block"}}
			s.Normalize()
			if err := s.Validate(); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "Caddyfile")
			os.WriteFile(cfg, []byte("{\n\tadmin off\n\tskip_install_trust\n}\n\n"+RenderWith(s, nil, opt)), 0o644)
			cmd := exec.Command(bin, "run", "--config", cfg, "--adapter", "caddyfile")
			cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
			out, _ := os.Create(filepath.Join(dir, "out"))
			cmd.Stdout, cmd.Stderr = out, out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
				if t.Failed() {
					b, _ := os.ReadFile(filepath.Join(dir, "out"))
					t.Logf("%s", tailStr(string(b), 3000))
				}
			}()
			base := fmt.Sprintf("http://127.0.0.1:%d", port)
			for i := 0; ; i++ {
				if c, err := net.Dial("tcp", base[7:]); err == nil {
					c.Close()
					break
				}
				if i > 200 {
					t.Fatal("caddy startet nicht")
				}
				time.Sleep(100 * time.Millisecond)
			}
			post := func(n int) int {
				body := `{"data":"` + strings.Repeat("a", n) + `"}`
				resp, err := http.Post(base+"/upload", "application/json", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				return resp.StatusCode
			}
			if got := post(100 << 10); got != 200 {
				t.Errorf("100 KiB: %d", got)
			}
			if got := post(200 << 10); got != 200 {
				t.Errorf("200 KiB: %d", got)
			}
			if got := post(2 << 20); got != 413 {
				t.Errorf("2 MiB: %d, erwartet 413", got)
			}
			resp, err := http.Get(base + "/?id=1'%20OR%20'1'='1")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Errorf("SQLi: %d", resp.StatusCode)
			}
			time.Sleep(300 * time.Millisecond)
			audit, _ := os.ReadFile(opt.WAFAuditLog)
			if !bytes.Contains(audit, []byte(`942100`)) || !bytes.HasPrefix(bytes.TrimSpace(audit), []byte("{")) {
				t.Errorf("Audit-Log ohne JSON-Eintrag für 942100: %s", tailStr(string(audit), 800))
			}
		})
	}
}
