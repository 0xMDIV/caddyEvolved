//go:build integration

package sites

import (
	"context"
	"crypto/tls"
	"fmt"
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

func TestIntegrationSecurityHeaders(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY") // the app's own choice wins
		w.Header().Set("X-Powered-By", "PHP/8")
		w.Header().Set("Server", "nginx")
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	dir := t.TempDir()
	httpsPort, httpPort := freePort(t), freePort(t)
	var snippets []string
	for _, lvl := range []string{"", HeadersStandard, HeadersStrict} {
		name := "h" + lvl
		if lvl == "" {
			name = "hoff"
		}
		s := Site{ID: name, Domains: []string{name + ".localhost"}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSInternal, SecurityHeaders: lvl, Enabled: true}
		s.Normalize()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		snippets = append(snippets, Render(s))
	}
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte(fmt.Sprintf("{\n\tadmin off\n\thttp_port %d\n\thttps_port %d\n\tskip_install_trust\n\tauto_https disable_redirects\n}\n\n%s", httpPort, httpsPort, strings.Join(snippets, "\n"))), 0o644)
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
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", httpsPort))
		},
	}}
	get := func(host string) http.Header {
		for i := 0; i < 100; i++ {
			resp, err := client.Get("https://" + host + "/")
			if err == nil {
				resp.Body.Close()
				return resp.Header
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s nicht erreichbar", host)
		return nil
	}
	off := get("hoff.localhost")
	if off.Get("Strict-Transport-Security") != "" || off.Get("X-Powered-By") != "PHP/8" {
		t.Errorf("off verändert Header: %v", off)
	}
	std := get("hstandard.localhost")
	for k, want := range map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
		"X-Robots-Tag":              "noindex, nofollow",
		"X-Frame-Options":           "DENY",
		"X-Powered-By":              "",
		"Server":                    "",
	} {
		if got := std.Get(k); got != want {
			t.Errorf("standard %s = %q, wollen %q", k, got, want)
		}
	}
	strict := get("hstrict.localhost")
	for k, want := range map[string]string{
		"Strict-Transport-Security":    "max-age=63072000; includeSubDomains; preload",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Permissions-Policy":           "geolocation=(), microphone=(), camera=(), payment=()",
	} {
		if got := strict.Get(k); got != want {
			t.Errorf("strict %s = %q, wollen %q", k, got, want)
		}
	}
}
