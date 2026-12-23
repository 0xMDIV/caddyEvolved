package i18n

import "testing"

func TestTranslateWithFallback(t *testing.T) {
	c := mustCatalog(map[string]string{
		"en": `{"a":{"hello":"Hello {name}","only":"English only","files":"{count, plural, one {# file} other {# files}}"}}`,
		"de": `{"a":{"hello":"Hallo {name}","files":"{count, plural, one {# Datei} other {# Dateien}}"}}`,
	})
	cases := []struct {
		lang, key, want string
		p               map[string]any
	}{
		{"de", "a.hello", "Hallo Nils", map[string]any{"name": "Nils"}},
		{"en", "a.hello", "Hello Nils", map[string]any{"name": "Nils"}},
		{"de", "a.only", "English only", nil},  // missing in de -> English
		{"fr", "a.hello", "Hello {name}", nil}, // unknown language -> English, unknown param stays
		{"de", "a.missing", "a.missing", nil},  // missing everywhere -> key (never empty)
		{"de", "a.files", "1 Datei", map[string]any{"count": 1}},
		{"de", "a.files", "3 Dateien", map[string]any{"count": 3}},
		{"en", "a.files", "0 files", map[string]any{"count": 0}},
	}
	for _, c2 := range cases {
		if got := c.T(c2.lang, c2.key, c2.p); got != c2.want {
			t.Errorf("T(%s, %s) = %q, wollen %q", c2.lang, c2.key, got, c2.want)
		}
	}
}

func TestMatchAcceptLanguage(t *testing.T) {
	c := mustCatalog(map[string]string{"en": `{}`, "de": `{}`})
	for in, want := range map[string]string{
		"de-DE,de;q=0.9,en;q=0.8": "de",
		"fr-FR,fr;q=0.9":          "en",
		"en-US":                   "en",
		"":                        "en",
		"fr;q=0.9,de;q=0.5":       "de",
	} {
		if got := c.Match(in); got != want {
			t.Errorf("Match(%q) = %q, wollen %q", in, got, want)
		}
	}
}

// The shipped catalogs: every German key exists in English and keeps the
// same placeholders.
func TestShippedCatalogs(t *testing.T) {
	langs := Default.Languages()
	if len(langs) < 2 || langs[0] != "en" {
		t.Fatalf("Sprachen = %v", langs)
	}
	en := Default.flat["en"]
	for _, lang := range langs[1:] {
		for k, v := range Default.flat[lang] {
			src, ok := en[k]
			if !ok {
				t.Errorf("%s: %s fehlt in en.json", lang, k)
				continue
			}
			if a, b := placeholders(src), placeholders(v); a != b {
				t.Errorf("%s: %s Platzhalter %s, englisch %s", lang, k, b, a)
			}
		}
	}
}
