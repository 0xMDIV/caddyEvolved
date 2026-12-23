package sites

import (
	"strings"
	"testing"
)

func TestLoginValidation(t *testing.T) {
	site := func(l Login) Site {
		s := Site{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"x:1"}, Login: &l}
		s.Normalize()
		return s
	}
	for name, l := range map[string]Login{
		"unbekannt": {Provider: "x", URL: "http://a:1"}, "ohne Adresse": {Provider: "authelia"}, "mit Pfad": {Provider: "authelia", URL: "http://a:1/x"},
		"Zeilenumbruch": {Provider: "authelia", URL: "http://a:1\nrespond ok"}, "Klammer": {Provider: "authelia", URL: "http://a{:1"},
		"alles ausgenommen": {Provider: "authelia", URL: "http://a:1", SkipPaths: []string{"/*"}}, "Leerzeichen": {Provider: "authelia", URL: "http://a:1", SkipPaths: []string{"/a /*"}},
		"ohne Prüfpfad": {Provider: "custom", URL: "http://a:1"}, "Header": {Provider: "custom", URL: "http://a:1", URI: "/v", Headers: []string{"A:B"}},
		"sich selbst": {Provider: "authelia", URL: "https://a.example.com"},
	} {
		if site(l).Validate() == nil {
			t.Errorf("%s angenommen", name)
		}
	}
	s := site(Login{Provider: "authentik", URL: "10.0.0.5:9000", URI: "/x", Headers: []string{"X"}, SkipPaths: []string{"/api/*"}})
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderWith(s, nil, Options{})
	for _, want := range []string{"request_header -X-Authentik-Username", "reverse_proxy /outpost.goauthentik.io/* http://10.0.0.5:9000", "@cev_login not path /api/* /outpost.goauthentik.io/*", "uri /outpost.goauthentik.io/auth/caddy"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt:\n%s", want, out)
		}
	}
}
