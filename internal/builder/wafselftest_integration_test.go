//go:build integration

package builder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/sites"
)

// Run with CEV_CADDY_BINS (comma separated) pointing at caddy builds with coraza-caddy:
//
//	go test -tags integration ./internal/builder -run Integration
//
// It catches what unit tests cannot: a method list in a format the bundled
// CRS version no longer accepts (911100 since CRS 4.31).
func TestIntegrationWAFSelfTest(t *testing.T) {
	bins := os.Getenv("CEV_CADDY_BINS")
	if bins == "" {
		t.Skip("CEV_CADDY_BINS nicht gesetzt")
	}
	detected := 0
	for _, bin := range strings.Split(bins, ",") {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			if wafSelfTestWith(t, bin) {
				detected++
			}
		})
	}
	if detected == 0 {
		t.Error("keine Binary mit CRS >= 4.31: das alte Methodenformat wurde nirgends als Fehler erkannt")
	}
}

// wafSelfTestWith reports whether the binary refuses the pre-4.31 format.
func wafSelfTestWith(t *testing.T, bin string) bool {
	list := []sites.Site{
		{ID: "vault", Domains: []string{"vault.example.com"}, Enabled: true,
			WAF: &sites.WAF{Enabled: true, Mode: "block", Methods: []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH"}}},
		{ID: "gym", Domains: []string{"gym.example.com"}, Enabled: true, WAF: &sites.WAF{Enabled: true}},
	}
	hook := func(mangle func(string) string) WAFSelfTest {
		return func(port func(int) int) (string, []WAFProbe, error) {
			cfg, ps := sites.WAFSelfTest(list, port)
			out := make([]WAFProbe, len(ps))
			for i, p := range ps {
				out[i] = WAFProbe{Site: p.Site, Method: p.Method, Host: p.Host, Port: p.Port}
			}
			return mangle(cfg), out, nil
		}
	}
	run := func(mangle func(string) string) (string, bool, error) {
		m, err := New(Config{Dir: t.TempDir(), WAFTest: hook(mangle)})
		if err != nil {
			t.Fatal(err)
		}
		return m.runWAFSelfTest(t.Context(), bin, func(l string) { t.Log(l) })
	}

	if out, ran, err := run(func(s string) string { return s }); err != nil || !ran {
		t.Errorf("aktuelles Format: ran=%v err=%v\n%s", ran, err, out)
	}

	// The pre-fix format must be caught, with the rule id.
	old := func(s string) string {
		return strings.Replace(s, "tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |DELETE| |PATCH|", "tx.allowed_methods=GET HEAD POST OPTIONS PUT DELETE PATCH", 1)
	}
	_, ran, err := run(old)
	if !ran {
		t.Fatal("Selbsttest lief nicht")
	}
	if err == nil {
		t.Log("CRS < 4.31: altes Format wird noch akzeptiert, neues ebenso (abwärtskompatibel)")
		return false
	}
	if !strings.Contains(err.Error(), "911100") || !strings.Contains(err.Error(), "vault") {
		t.Errorf("Meldung ohne Regel/Site: %v", err)
	}
	t.Log(err)
	return true
}
