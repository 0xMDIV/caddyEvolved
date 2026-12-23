package sites

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func wildcardOptions() Options {
	return Options{Caps: Caps{Wildcard: true, DNS: map[string]bool{"cloudflare": true}},
		Global: Global{Wildcards: []Wildcard{{Domain: "example.com", Provider: "cloudflare"}}}}
}

func TestWildcardNormalizeValidate(t *testing.T) {
	g := Global{Wildcards: []Wildcard{{" *.Example.com. ", "cloudflare"}, {"example.com", "cloudflare"}}}
	g.Normalize()
	if len(g.Wildcards) != 1 || g.Wildcards[0].Domain != "example.com" {
		t.Fatalf("%+v", g.Wildcards)
	}
	if err := g.Validate(); err != nil {
		t.Error(err)
	}
	for _, w := range []Wildcard{{"co.uk", "cloudflare"}, {"localhost", "cloudflare"}, {"example.com", "coraza"}, {"exa mple.com", "cloudflare"}} {
		if (Global{Wildcards: []Wildcard{w}}).Validate() == nil {
			t.Errorf("%+v angenommen", w)
		}
	}
}

func TestWildcardRender(t *testing.T) {
	o := wildcardOptions()
	out := RenderWildcards(o, nil)
	if !strings.Contains(out, "*.example.com {") || !strings.Contains(out, "dns cloudflare") || !strings.Contains(out, "\tabort\n") {
		t.Errorf("%s", out)
	}
	// A site for the same address wins, otherwise caddy refuses both.
	if RenderWildcards(o, []Site{{Domains: []string{"*.example.com"}, Enabled: true}}) != "" {
		t.Error("doppelte Adresse")
	}
	o.Caps.Wildcard = false
	if RenderWildcards(o, nil) != "" {
		t.Error("für alte caddy-Version geschrieben")
	}
}

func TestWildcardFileFollowsOptions(t *testing.T) {
	dir := t.TempDir()
	m := New(filepath.Join(dir, "sites.json"), filepath.Join(dir, "sites"), filepath.Join(dir, "Caddyfile"))
	file := filepath.Join(dir, "sites", WildcardFileName)
	m.SetOptions(wildcardOptions())
	if err := m.Sync(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil || m.NeedsSync() {
		t.Fatalf("%v", err)
	}
	m.SetOptions(Options{})
	if !m.NeedsSync() {
		t.Error("NeedsSync übersieht die Datei")
	}
	m.Sync(t.Context(), nil)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("Datei bleibt liegen")
	}
}

func TestWildcardSuggestions(t *testing.T) {
	list := []Site{
		{Domains: []string{"a.example.com", "https://b.example.com:8443", "example.com"}, TLS: TLSDNS, DNSProvider: "cloudflare"},
		{Domains: []string{"shop.example.co.uk", "example.co.uk"}, TLS: TLSAuto},
		{Domains: []string{"nas.lan", ":8080", "x.home.arpa"}, TLS: TLSAuto},
		{Domains: []string{"c.internal.example.com"}, TLS: TLSInternal},
	}
	if got := SuggestWildcards(list, nil); !slices.Equal(got, []string{"example.co.uk", "example.com"}) {
		t.Errorf("%v", got)
	}
	wc, err := WildcardsFromSites(list, nil)
	if err != nil || len(wc) != 2 || wc[1].Provider != "cloudflare" {
		t.Errorf("%v %v", wc, err)
	}
	if _, err := WildcardsFromSites(nil, nil); err == nil {
		t.Error("ohne Sites kein Fehler")
	}
	w := Wildcard{Domain: "example.com"}
	for h, want := range map[string]bool{"a.example.com": true, "example.com": false, "a.b.example.com": false, "https://a.example.com:443": true} {
		if w.Covers(h) != want {
			t.Errorf("Covers(%s) != %v", h, want)
		}
	}
}
