package sites

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlaceholderRemovedWithFirstSite(t *testing.T) {
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	start := "{\n\tadmin localhost:2019\n}\n\nimport " + filepath.ToSlash(filepath.Join(dir, "sites")) + "/*.caddy\n" + Placeholder
	os.WriteFile(cf, []byte(start), 0o644)
	m := New(filepath.Join(dir, "sites.json"), filepath.Join(dir, "sites"), cf)
	s := Site{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"10.0.0.1:80"}, Enabled: true}
	if _, err := m.Upsert(context.Background(), s, true, nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(cf)
	if strings.Contains(string(data), ":2015") || strings.Contains(string(data), "Noch keine Site") {
		t.Errorf("Platzhalter noch da:\n%s", data)
	}
	if !strings.Contains(string(data), "import ") || !strings.Contains(string(data), "admin localhost:2019") {
		t.Errorf("anderer Inhalt verloren:\n%s", data)
	}
	// Last site disabled → placeholder back.
	s.Enabled = false
	if _, err := m.Upsert(context.Background(), s, false, nil); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(cf)
	if strings.Count(string(data), ":2015 {") != 1 {
		t.Errorf("Platzhalter nicht zurück:\n%s", data)
	}
}

func TestPlaceholderHandEdited(t *testing.T) {
	in := "{\n}\n# Noch keine Site angelegt\n:2015 {\n  respond \"caddyEvolved: noch keine Site konfiguriert\"\n}\nexample.com {\n\trespond hi\n}\n"
	out, changed := withPlaceholder(in, false)
	if !changed || strings.Contains(out, "2015") || !strings.Contains(out, "example.com {") {
		t.Errorf("%v\n%s", changed, out)
	}
	// A foreign :2015 site stays.
	foreign := "{\n}\n:2015 {\n\trespond \"mein Dienst\"\n}\n"
	if out, changed := withPlaceholder(foreign, false); changed || out != foreign {
		t.Error("fremde :2015-Site angefasst")
	}
}
