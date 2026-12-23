package i18nsync

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/ai"
)

type fakeAI struct{ seen string }

func (f *fakeAI) Turn(_ context.Context, system string, _ []ai.ToolDef, h []ai.Message) (ai.Message, error) {
	f.seen = system
	var items []Item
	json.Unmarshal([]byte(h[0].Text), &items)
	out := map[string]string{}
	for _, it := range items {
		out[it.Key] = "Die " + it.Text // keeps "Site" and {name}
	}
	b, _ := json.Marshal(out)
	return ai.Message{Role: ai.RoleAssistant, Text: "Hier:\n" + string(b)}, nil
}
func (f *fakeAI) Models(context.Context) ([]string, error) { return nil, nil }

// Acceptance E3: a new EN key is reported, a draft keeps glossary terms,
// the check fails on a lost placeholder.
func TestSyncAcceptance(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "en.json"), []byte(`{"site":{"saved":"Site {name} saved","new":"Site created"},"x":"Old"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "de.json"), []byte(`{"site":{"saved":"Site {name} gespeichert"},"gone":"weg"}`), 0o644)
	en, _ := LoadFlat(filepath.Join(dir, "en.json"))
	de, _ := LoadFlat(filepath.Join(dir, "de.json"))
	r := Compare("de", en, de, Hashes{"de": {"site.saved": Hash("Site {name} saved")}})
	if strings.Join(r.Missing, ",") != "site.new,x" || strings.Join(r.Orphan, ",") != "gone" || len(r.Stale) != 0 {
		t.Fatalf("%+v", r)
	}
	// The English text changes → the translation is stale.
	r = Compare("de", Flat{"site.saved": "Site {name} was saved"}, de, Hashes{"de": {"site.saved": Hash("Site {name} saved")}})
	if strings.Join(r.Stale, ",") != "site.saved" {
		t.Errorf("veraltet: %+v", r)
	}
	f := &fakeAI{}
	drafts, err := AITranslator{Provider: f}.Translate(context.Background(), "de", []Item{{Key: "site.new", Text: "Site created"}}, []string{"Site", "WAF"})
	if err != nil || drafts["site.new"] != "Die Site created" {
		t.Fatalf("%v %v", drafts, err)
	}
	if !strings.Contains(f.seen, "Site, WAF") || !strings.Contains(f.seen, "German") {
		t.Errorf("Glossar/Sprache nicht im Auftrag: %s", f.seen)
	}
	probs := Check("de", Flat{"a": "Site {name} saved", "b": "WAF on", "c": "Text"}, Flat{"a": "Site gespeichert", "b": "Web-Firewall an", "c": ""}, []string{"Site", "WAF"})
	got := map[string]string{}
	for _, p := range probs {
		got[p.Key] += p.Text
	}
	if !strings.Contains(got["a"], "Platzhalter") || !strings.Contains(got["b"], "WAF") || got["c"] != "leer" {
		t.Errorf("%v", probs)
	}
	if p := Check("de", Flat{"a": "{count, plural, one {# Site} other {# Sites}}"}, Flat{"a": "{count, plural, one {# Site} other {# Sites}}"}, []string{"Site"}); len(p) > 0 {
		t.Errorf("Plural: %v", p)
	}
}

func TestSetNested(t *testing.T) {
	p := filepath.Join(t.TempDir(), "de.json")
	os.WriteFile(p, []byte(`{"a":{"b":"x"}}`), 0o644)
	if err := SetNested(p, Flat{"a.c": "<y> & z", "n.m.o": "neu"}); err != nil {
		t.Fatal(err)
	}
	f, _ := LoadFlat(p)
	if f["a.b"] != "x" || f["a.c"] != "<y> & z" || f["n.m.o"] != "neu" {
		t.Errorf("%v", f)
	}
	if data, _ := os.ReadFile(p); strings.Contains(string(data), `\u003c`) {
		t.Error("escaped")
	}
}

func TestDeepLProtectsPlaceholdersAndTerms(t *testing.T) {
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "DeepL-Auth-Key k:fx" {
			w.WriteHeader(403)
			return
		}
		var in struct {
			Text       []string `json:"text"`
			IgnoreTags []string `json:"ignore_tags"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		sent = in.Text
		w.Write([]byte(`{"translations":[{"text":"<x>Site</x> <x>{name}</x> gespeichert &amp; fertig"}]}`))
	}))
	defer srv.Close()
	out, err := DeepL{Key: "k:fx", URL: srv.URL}.Translate(context.Background(), "de", []Item{{Key: "k", Text: "Site {name} saved & done"}}, []string{"Site"})
	if err != nil {
		t.Fatal(err)
	}
	if sent[0] != "<x>Site</x> <x>{name}</x> saved &amp; done" {
		t.Errorf("gesendet: %q", sent[0])
	}
	if out["k"] != "Site {name} gespeichert & fertig" {
		t.Errorf("%q", out["k"])
	}
}

func TestLintUI(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.tsx"), []byte(`export function A() {
  return <div title="Ein fester Titel">
    <span>{t("x.y")}</span>
    <b>Fest im Code</b>
    <i>{n} items</i>
    // <b>Kommentar hier</b>
  </div>;
}
`), 0o644)
	hits, _ := LintUI(dir)
	var texts []string
	for _, h := range hits {
		texts = append(texts, h.Text)
	}
	if strings.Join(texts, "|") != "Ein fester Titel|Fest im Code" {
		t.Errorf("%v", texts)
	}
}

func TestShippedFilesPass(t *testing.T) {
	en, err := LoadFlat("../../i18n/en.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range Languages("../../i18n") {
		tr, _ := LoadFlat(filepath.Join("../../i18n", l+".json"))
		if p := Check(l, en, tr, GlossaryTerms("../../i18n", l)); len(p) > 0 {
			t.Errorf("%s: %v", l, p[:min(len(p), 10)])
		}
	}
}

// The UI has no text left outside the catalogs (E4).
func TestNoHardCodedUITexts(t *testing.T) {
	for text, want := range map[string]bool{"Save the site": true, "Rate Limit": false, "DE AT CH": false, "/login* /api/auth*": false, "Diese Site löschen": true} {
		if got := isSentence(text); got != want {
			t.Errorf("isSentence(%q) = %v", text, got)
		}
	}
	hits, err := LintUI("../../ui/src")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		t.Errorf("%s:%d: text outside tr(): %q", h.File, h.Line, h.Text)
	}
}

// A new xx.json is a new language without any change in the code (E5).
func TestNewLanguageFromItsFile(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"en.json": `{"a":"One","b":"Two"}`, "fr.json": `{"a":"Un"}`, "glossary.json": `{"terms":[]}`, "fr.review.json": `{}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := Languages(dir); len(got) != 1 || got[0] != "fr" {
		t.Fatalf("Languages = %v", got)
	}
	en, _ := LoadFlat(filepath.Join(dir, "en.json"))
	fr, _ := LoadFlat(filepath.Join(dir, "fr.json"))
	if r := Compare("fr", en, fr, Hashes{}); len(r.Missing) != 1 || r.Missing[0] != "b" {
		t.Errorf("missing = %v", r.Missing)
	}
}

func TestAdoptedKeysBecomeStale(t *testing.T) {
	h := Hashes{"de": {"old": Hash("Old")}}
	tr := Flat{"old": "Alt", "new": "Neu"}
	h.Adopt("de", Flat{"old": "Old, changed", "new": "New"}, tr)
	r := Compare("de", Flat{"old": "Old, changed", "new": "New, changed"}, tr, h)
	if len(r.Stale) != 2 {
		t.Errorf("stale = %v, want both", r.Stale)
	}
}
