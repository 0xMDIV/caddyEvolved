//go:build integration

package sites

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Acceptance H5: without a login the visitor lands at the portal, with one
// at the app; the API exception stays open, but never with a claimed user.
func TestIntegrationPagesLogin(t *testing.T) {
	bin := integrationBins(t)[0]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "app user=%q", r.Header.Values("Remote-User"))
	}))
	defer app.Close()
	portal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/outpost.goauthentik.io/start") {
			io.WriteString(w, "portal")
			return
		}
		if r.URL.Path != "/api/authz/forward-auth" && r.URL.Path != "/outpost.goauthentik.io/auth/caddy" {
			w.WriteHeader(404)
			return
		}
		if c, err := r.Cookie("session"); err != nil || c.Value != "ok" {
			http.Redirect(w, r, "https://auth.example.com/?rd=https://"+r.Header.Get("X-Forwarded-Host")+r.Header.Get("X-Forwarded-Uri"), 302)
			return
		}
		w.Header().Set("Remote-User", "nils")
	})
	plain, secure := httptest.NewServer(portal), httptest.NewTLSServer(portal)
	defer plain.Close()
	defer secure.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := func(l Login) func(path, cookie string) (int, string, string) {
		port := freePort(t)
		s := Site{ID: "a", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(app.URL, "http://")}, TLS: TLSOff, Enabled: true, Login: &l}
		s.Normalize()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		base := startCaddy(t, bin, t.TempDir(), RenderWith(s, nil, Options{}), port)
		return func(path, cookie string) (int, string, string) {
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Header.Set("Remote-User", "admin")
			if cookie != "" {
				req.Header.Set("Cookie", "session="+cookie)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b), resp.Header.Get("Location")
		}
	}
	for name, l := range map[string]Login{
		"http":  {Provider: "authelia", URL: plain.URL, SkipPaths: []string{"/api/*"}},
		"https": {Provider: "authelia", URL: secure.URL, Insecure: true, SkipPaths: []string{"/api/*"}},
	} {
		get := start(l)
		if c, _, loc := get("/x?y=1", ""); c != 302 || !strings.HasPrefix(loc, "https://auth.example.com/?rd=") || !strings.HasSuffix(loc, "/x?y=1") {
			t.Errorf("%s ohne Login: %d %s", name, c, loc)
		}
		if c, b, _ := get("/", "ok"); c != 200 || b != `app user=["nils"]` {
			t.Errorf("%s nach Login: %d %s", name, c, b)
		}
		if c, b, _ := get("/api/v1", ""); c != 200 || b != `app user=[]` {
			t.Errorf("%s Ausnahme: %d %s", name, c, b)
		}
		if c, _, _ := get("/apix", ""); c != 302 {
			t.Errorf("%s ähnlicher Pfad: %d", name, c)
		}
		if c, _, _ := get("/api/../x", ""); c != 302 {
			t.Errorf("%s Pfad-Trick: %d", name, c)
		}
	}
	get := start(Login{Provider: "authentik", URL: plain.URL})
	if c, b, _ := get("/outpost.goauthentik.io/start?rd=x", ""); c != 200 || b != "portal" {
		t.Errorf("authentik-Pfad: %d %s", c, b)
	}
	if c, _, _ := get("/", ""); c != 302 {
		t.Errorf("authentik ohne Login: %d", c)
	}
	plain.Close()
	if c, _, _ := get("/", "ok"); c != 502 {
		t.Errorf("Portal weg: %d, erwartet 502 (geschlossen)", c)
	}
}
