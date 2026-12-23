//go:build integration

package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/sites"
)

// A visitor sets up an app, logs in and reaches the site, through a real
// caddy and the real handlers.
func TestIntegrationSiteLogin(t *testing.T) {
	bins := os.Getenv("CEV_CADDY_BINS")
	if bins == "" {
		t.Skip("CEV_CADDY_BINS nicht gesetzt")
	}
	s, _, acl := loginSite(t)
	var seen http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "app %s %s %s", r.Method, r.URL, b)
	}))
	defer backend.Close()
	panel := httptest.NewTLSServer(s.Handler())
	defer panel.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	opt := s.siteOptions()
	opt.CFAccessVerify, opt.AccessLog = panel.URL, ""
	site := sites.Site{ID: "a", Domains: []string{addr}, Mode: sites.ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: sites.TLSOff, Enabled: true, AccessList: acl.ID}
	site.Normalize()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte("{\n\tadmin off\n\tskip_install_trust\n}\n\n"+sites.RenderWith(site, &acl, opt)), 0o644)
	cmd := exec.Command(strings.Split(bins, ",")[0], "run", "--config", cfg, "--adapter", "caddyfile")
	cmd.Env = append(os.Environ(), "HOME="+dir)
	var log strings.Builder
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		if i > 200 {
			t.Fatal("caddy startet nicht")
		}
		time.Sleep(50 * time.Millisecond)
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	do := func(method, path string, form url.Values, accept string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(form.Encode()))
		req.Header.Set("Accept", accept)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	const page = "text/html"
	if r, _ := do("GET", "/api", nil, "*/*"); r.StatusCode != 401 {
		t.Errorf("Programm ohne Anmeldung: %d", r.StatusCode)
	}
	if r, _ := do("POST", "/x", nil, page); r.StatusCode != 401 {
		t.Errorf("POST ohne Anmeldung: %d", r.StatusCode)
	}
	r, b := do("GET", "/ordner?x=1&y=2", nil, page)
	if r.Request.URL.Path != sites.LoginPath || !strings.Contains(b, "name=password") || seen != nil {
		t.Fatalf("%s %s", r.Request.URL, b)
	}
	login := r.Request.URL.RequestURI()
	if r, _ := do("POST", login, url.Values{"user": {"oma"}, "password": {"falsch"}}, page); r.StatusCode != 401 {
		t.Errorf("falsches Passwort: %d", r.StatusCode)
	}
	_, b = do("POST", login, url.Values{"user": {"oma"}, "password": {"geheim-1"}}, page)
	step, secret := regexp.MustCompile(`name=step value='([^']+)'`).FindStringSubmatch(b), regexp.MustCompile(`<code>([A-Z2-7]+)</code>`).FindStringSubmatch(b)
	if step == nil || secret == nil || !strings.Contains(b, "<svg") {
		t.Fatal(b)
	}
	if r, _ := do("GET", "/", nil, "*/*"); r.StatusCode != 401 {
		t.Errorf("nur mit Passwort drin: %d", r.StatusCode)
	}
	if r, _ := do("POST", login, url.Values{"step": step[1:], "code": {"000000"}}, page); r.StatusCode != 401 {
		t.Errorf("falscher Code: %d", r.StatusCode)
	}
	if r, b := do("POST", login, url.Values{"step": step[1:], "code": {auth.TOTPCode(secret[1], time.Now())}}, page); r.StatusCode != 200 || b != "app GET /ordner?x=1&y=2 " {
		t.Fatalf("%d %q", r.StatusCode, b)
	}
	jar.SetCookies(&url.URL{Scheme: "http", Host: addr}, []*http.Cookie{{Name: "app", Value: "1"}})
	if _, b := do("POST", "/api", url.Values{"q": {"1"}}, "*/*"); b != "app POST /api q=1" {
		t.Errorf("angemeldet: %q", b)
	}
	if ck := seen.Get("Cookie"); strings.Contains(ck, sites.SiteCookie) || !strings.Contains(ck, "app=1") {
		t.Errorf("Cookies am Dienst: %q", ck)
	}
	do("POST", sites.LoginPath, url.Values{"logout": {"1"}}, page)
	if r, _ := do("GET", "/", nil, "*/*"); r.StatusCode != 401 {
		t.Errorf("nach dem Abmelden: %d", r.StatusCode)
	}
	_, b = do("POST", login, url.Values{"user": {"oma"}, "password": {"geheim-1"}}, page)
	if !strings.Contains(b, "name=code") || strings.Contains(b, secret[1]) || strings.Contains(b, "<svg") {
		t.Errorf("zweite Anmeldung: %s", b)
	}
	panel.Close()
	if r, _ := do("GET", "/", nil, page); r.StatusCode != 502 {
		t.Errorf("caddyEvolved aus: %d", r.StatusCode)
	}
}
