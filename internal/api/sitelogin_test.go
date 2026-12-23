package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"caddyevolved/internal/sites"
)

// loginSite is a site whose access list asks oma for a password and a code.
func loginSite(t *testing.T) (*Server, string, sites.AccessList) {
	t.Helper()
	s, tok := presetServer(t)
	h, _ := bcrypt.GenerateFromPassword([]byte("geheim-1"), bcrypt.MinCost)
	l, err := s.Sites.UpsertACL(t.Context(), sites.AccessList{ID: "familie", Name: "Familie", TwoFactor: true, Users: []sites.ACLUser{{Username: "oma", Hash: string(h)}}}, true, func(context.Context) (string, error) { return "", nil })
	if err != nil {
		t.Fatal(err)
	}
	return s, tok, l
}

func TestSiteLoginOnlyForCaddy(t *testing.T) {
	s, _, _ := loginSite(t)
	st, _ := s.siteLogins()
	get := func(path, remote string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for _, p := range []string{"/api/site-auth", "/api/site-login"} {
		q := p + "?site=a&list=familie&k="
		if c := get(q+st.Key, "198.51.100.1:9"); c != 403 {
			t.Errorf("%s von außen: %d", p, c)
		}
		if c := get(q+"falsch", "127.0.0.1:9"); c != 403 {
			t.Errorf("%s ohne Schlüssel: %d", p, c)
		}
	}
	if c := get("/api/site-auth?site=a&list=fehlt&k="+st.Key, "127.0.0.1:9"); c != 401 {
		t.Errorf("unbekannte Liste: %d", c)
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{"/a?b=c": "/a?b=c", "//boese.example": "/", "/\\boese.example": "/", "https://boese.example/": "/", "": "/", sites.LoginPath + "?x": "/", "javascript:1": "/", "/\t/boese.example": "/"} {
		if got := localPath(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// An older client that does not know the setting must not switch it off.
func TestACLUpdateKeepsTwoFactor(t *testing.T) {
	s, tok, _ := loginSite(t)
	call := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	on := func() bool {
		l, _ := s.Sites.ListACL()
		return l[0].TwoFactor
	}
	if c, b := call("PUT", "/api/access-lists/familie", `{"name":"Neu","users":[{"username":"oma"}]}`); c != 200 || !on() {
		t.Error(c, b, on())
	}
	if c, _ := call("POST", "/api/access-lists/familie/users/oma/reset-2fa", ""); c != http.StatusForbidden {
		t.Errorf("API-Token setzt die App zurück: %d", c)
	}
	if c, b := call("PUT", "/api/access-lists/familie", `{"name":"Neu","twoFactor":false,"users":[{"username":"oma"}]}`); c != 200 || on() {
		t.Error(c, b, on())
	}
}

func TestDamagedSiteLoginsCloseTheSite(t *testing.T) {
	s, _, l := loginSite(t)
	s.siteLogin = nil
	os.WriteFile(filepath.Join(s.Paths.Etc, "site-logins.json"), []byte("{"), 0o600)
	out := sites.RenderWith(sites.Site{ID: "a", Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"127.0.0.1:1"}, Enabled: true, AccessList: l.ID}, &l, s.siteOptions())
	if strings.Contains(out, "basic_auth") || !strings.Contains(out, "respond 403") {
		t.Error(out)
	}
}
