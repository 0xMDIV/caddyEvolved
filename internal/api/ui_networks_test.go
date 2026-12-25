package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestLocalCallbacksOnly(t *testing.T) {
	s := &Server{Bind: "0.0.0.0"}
	for _, path := range []string{"/api/guest", "/api/site-auth", "/api/status-page", "/api/cf-access/verify", "/api/site-login", "/mcp", "/api/login", "/"} {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		want := path != "/mcp" && path != "/api/login" && path != "/"
		if s.localCaddyCallback(r) != want {
			t.Error(path)
		}
		r.RemoteAddr = "192.0.2.1:9999"
		if s.localCaddyCallback(r) {
			t.Fatal(path)
		}
	}
}

func TestUINetworksTrial(t *testing.T) {
	s, _ := presetServer(t)
	s.uiAccess.rules = "192.168.10.0/24\n2001:db8::/32"
	s.uiAccess.until = time.Now().Add(time.Minute)
	for addr, ok := range map[string]bool{"192.168.10.4:10": true, "[::ffff:192.168.10.5]:10": true, "192.168.101.4:10": false, "[2001:db8::1]:10": true, "[::1]:10": false} {
		if s.uiPeerAllowed(addr) != ok {
			t.Errorf("%s", addr)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	r.RemoteAddr = "203.0.113.1:1234"
	r.Header.Set("X-Forwarded-For", "192.168.10.9")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("spoofed header: %d", w.Code)
	}
	s.uiAccess.until = time.Now().Add(-time.Second)
	if !s.uiPeerAllowed(r.RemoteAddr) {
		t.Fatal("trial did not expire")
	}
	if err := os.WriteFile(s.networkFile(), []byte("10.0.0.0/8"), 0600); err != nil {
		t.Fatal(err)
	}
	if s.uiPeerAllowed(r.RemoteAddr) {
		t.Fatal("persistent rule ignored")
	}
	if allowedUIAddress("10.0.0.1", "10.0.0.0/8 bad") || allowedUIAddress("10.0.0.1", "10.0.0.1/8") {
		t.Fatal("bad prefix accepted")
	}
}
