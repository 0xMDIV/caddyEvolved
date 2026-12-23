package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestTerminalLanguage(t *testing.T) {
	for _, c := range []struct{ own, all, lang, want string }{
		{"", "", "de_DE.UTF-8", "de"},
		{"", "", "C.UTF-8", "en"},
		{"", "", "", "en"},
		{"", "en_US.UTF-8", "de_DE.UTF-8", "en"},
		{"de", "en_US.UTF-8", "", "de"},
	} {
		t.Setenv("CADDYEVOLVED_LANG", c.own)
		t.Setenv("LC_ALL", c.all)
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", c.lang)
		if got := terminalLanguage(); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestHelpInBothLanguages(t *testing.T) {
	for lang, want := range map[string]string{"en": "Show the version of caddyEvolved and caddy", "de": "Version von caddyEvolved und caddy anzeigen"} {
		t.Setenv("CADDYEVOLVED_LANG", lang)
		var out, errs bytes.Buffer
		if code := RunLocalized([]string{"help"}, &out, &errs); code != 0 || !strings.Contains(out.String(), want) {
			t.Errorf("%s: %d\n%s", lang, code, out.String())
		}
	}
}
