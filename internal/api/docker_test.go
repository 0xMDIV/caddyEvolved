package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"caddyevolved/internal/dockerhost"
	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
)

// Acceptance I1/I2: a container appears with name, image and port, and the
// site made from it is valid and matches the hand-built vault site.
func TestDockerToSite(t *testing.T) {
	s, tok := presetServer(t)
	s.Sites.SetOptions(func() sites.Options { o := s.siteOptions(); o.Caps.WAF = true; return o }())
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"Id":"0123456789abcdef","Names":["/vault"],"Image":"ghcr.io/vaultwarden/server:1.32","Labels":{"caddyevolved.domain":"vault.example.com"},
			"Ports":[{"IP":"0.0.0.0","PrivatePort":3012,"PublicPort":3012,"Type":"tcp"},{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8090,"Type":"tcp"}],"HostConfig":{"NetworkMode":"bridge"}}]`)
	}))
	defer docker.Close()
	h := dockerhost.Host{ID: "pi", Name: "Pi", Via: dockerhost.ViaTCP, URL: docker.URL, Address: "192.168.10.132", Key: "GEHEIM"}
	if err := dockerhost.Save(s.dockerFile(), []dockerhost.Host{h}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path string, body any) (int, []byte) {
		data, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(data)))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	if _, b := call("GET", "/api/docker/hosts", nil); strings.Contains(string(b), "GEHEIM") || !strings.Contains(string(b), `"hasKey":true`) {
		t.Errorf("Schlüssel: %s", b)
	}
	if c, _ := call("PUT", "/api/docker/hosts/pi", h); c != 403 {
		t.Errorf("Token darf Docker-Hosts ändern: %d", c)
	}
	var found struct{ Hosts []dockerResult }
	_, b := call("GET", "/api/docker/containers", nil)
	json.Unmarshal(b, &found)
	if len(found.Hosts) != 1 || len(found.Hosts[0].Containers) != 1 {
		t.Fatalf("%s", b)
	}
	c := found.Hosts[0].Containers[0]
	if c.Name != "vault" || c.App != "vaultwarden" || c.Upstream != "192.168.10.132:8090" || c.Site != "" {
		t.Fatalf("%+v", c)
	}
	var filled struct {
		Site       sites.Site
		WAFMissing bool
	}
	code, b := call("POST", "/api/apps/"+c.App+"/site", map[string]any{"domains": c.Domains, "upstreams": []string{c.Upstream}})
	json.Unmarshal(b, &filled)
	if code != 200 || filled.WAFMissing {
		t.Fatalf("%d %s", code, b)
	}
	out := s.Sites.PreviewFor(filled.Site)
	for _, want := range []string{"reverse_proxy 192.168.10.132:8090", "/admin*", "admin-path-blocked", "nosniff", "health_uri /alive", "|PATCH|", "coraza_waf"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt:\n%s", want, out)
		}
	}
	filled.Site.WAF = nil // the fake caddy has no plugins
	if code, b := call("POST", "/api/sites", filled.Site); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	if _, b := call("GET", "/api/docker/containers", nil); !strings.Contains(string(b), `"site":"vault-example-com"`) {
		t.Errorf("vorhandene Site nicht erkannt: %s", b)
	}
	if c, _ := call("POST", "/api/presets/app-vaultwarden/apply", map[string]any{}); c != 400 {
		t.Errorf("App-Vorlage auf alle Sites: %d", c)
	}
}

func TestAppDetect(t *testing.T) {
	s, tok := presetServer(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/login", 302)
			return
		}
		io.WriteString(w, "<html><title>Grafana</title>")
	}))
	defer app.Close()
	for up, want := range map[string]string{strings.TrimPrefix(app.URL, "http://"): `"app":"grafana"`, "http://": "bad_request", "127.0.0.1:1": "unreachable"} {
		req := httptest.NewRequest("POST", "/api/apps/detect", strings.NewReader(`{"upstream":"`+up+`"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %s", up, rec.Body)
		}
	}
	list, errs := presets.Load("")
	n := 0
	for _, p := range list {
		if p.App != nil {
			n++
		}
	}
	if n != 12 || errs != nil {
		t.Errorf("%d Vorlagen %v", n, errs)
	}
	for img, want := range map[string]string{"nextcloud:30-apache": "nextcloud", "codeberg.org/forgejo/forgejo:9@sha256:ab": "gitea", "docker.n8n.io/n8nio/n8n": "n8n", "localhost:5000/grafana/grafana": "grafana", "postgres": ""} {
		if p, _ := presets.ByImage(list, img); p.AppID() != want {
			t.Errorf("%s → %q", img, p.AppID())
		}
	}
}
