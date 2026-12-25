package sites

import (
	"strings"
	"testing"
)

func TestSecurityHeaderLevels(t *testing.T) {
	base := Site{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: TLSAuto, Enabled: true}
	if out := Render(base); strings.Contains(out, "header {") {
		t.Errorf("off rendert Header:\n%s", out)
	}
	std := base
	std.SecurityHeaders = "Standard"
	std.Normalize()
	if err := std.Validate(); err != nil {
		t.Fatal(err)
	}
	out := Render(std)
	for _, want := range []string{
		"\theader {\n\t\tStrict-Transport-Security \"max-age=63072000; includeSubDomains\"\n",
		"X-Content-Type-Options nosniff", "?Referrer-Policy strict-origin-when-cross-origin",
		`?Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()"`, `X-Robots-Tag "noindex, nofollow"`, "-Server", "-X-Powered-By",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("standard ohne %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "X-Frame-Options") || strings.Contains(out, "preload") {
		t.Errorf("standard mit strict-Headern:\n%s", out)
	}
	strict := base
	strict.SecurityHeaders = HeadersStrict
	out = Render(strict)
	if strings.Count(out, "\theader ?") != 4 {
		t.Errorf("expected independent default headers:\n%s", out)
	}
	for _, want := range []string{"includeSubDomains; preload", "Referrer-Policy no-referrer", "?X-Frame-Options SAMEORIGIN", "?Cross-Origin-Opener-Policy same-origin", "?Cross-Origin-Resource-Policy same-origin"} {
		if !strings.Contains(out, want) {
			t.Errorf("strict ohne %q:\n%s", want, out)
		}
	}
	plain := std
	plain.TLS = TLSOff
	if strings.Contains(Render(plain), "Strict-Transport-Security") {
		t.Error("HSTS bei http")
	}
	bad := base
	bad.SecurityHeaders = "max"
	if bad.Validate() == nil {
		t.Error("ungültige Stufe akzeptiert")
	}
	off := base
	off.SecurityHeaders = "off"
	off.Normalize()
	if off.SecurityHeaders != "" {
		t.Error("off nicht normalisiert")
	}
}
