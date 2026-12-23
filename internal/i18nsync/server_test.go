package i18nsync

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerTextsFindsTheForms(t *testing.T) {
	dir := t.TempDir()
	src := "package x\n\nimport \"fmt\"\n\ntype T struct{ A string `json:\"fehler\"` }\n\nfunc f(id string, n int) string {\n" +
		"\tfmt.Println(\"Backup \" + id + \" nicht erstellt: \" + fmt.Sprintf(\"noch %d MB frei\", n))\n" +
		"\treturn fmt.Sprintf(\"%d %% nicht belegt\\nzweite Zeile ist leer\", n) + \"english only\"\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ServerTexts(dir, Flat{}, Flat{})
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, g := range got {
		texts = append(texts, g.Text)
	}
	for _, want := range []string{"Backup {a} nicht erstellt: {b}", "noch {a} MB frei", "{a} % nicht belegt"} {
		if !strings.Contains(strings.Join(texts, "\n"), want) {
			t.Errorf("%q not found in %q", want, texts)
		}
	}
	for _, g := range texts {
		if strings.Contains(g, "json") || g == "fehler" {
			t.Errorf("struct tag reported: %q", g)
		}
	}
}

// notTranslated are German texts that never reach the user as a message.
var notTranslated = map[string]string{
	"geblockt": "old name of a tag in stored logs", "fehler": "old name of a tag in stored logs", "falle": "old block reason in stored logs",
	"geschuetzt": "old block reason in stored logs", "verstoesse": "old block reason in stored logs", "admin-gesperrt": "old block reason in stored logs",
	"firewall-land": "old block reason in stored logs", "acl-land": "old block reason in stored logs",
	`"(keine gültigen Argumente)"`:                         "entry of the tamper-evident AI log",
	"Antworte nur mit dem Wort OK.":                        "prompt of the connection test",
	`description: "Netze, die caddyEvolved nie sperrt"`:    "comment in a CrowdSec file",
	`respond "caddyEvolved: noch keine Site konfiguriert"`: "generated Caddyfile",
	"Zugriff aus diesem Land nicht erlaubt":                "answer in the generated Caddyfile",
	`BOUNCER_KEY_caddyevolved: "<langer Zufallswert>"`:     "compose template",
	"{a}/repos/{b}/releases/latest":                        "address", "{a}/repos/{b}/releases?per_page={c}": "address", "{a}/repos/{b}/releases/tags/{c}": "address",
	"{a}# Eigene Regeln": "generated Caddyfile",
	"agents":             "key", "hostname": "key", "trust_der {a}": "generated Caddyfile", "LANG": "variable",
	"Traffic statistics: totals, time series, top paths/IPs/agents/status codes, blocked requests. {a}": "tool text for the AI, English",
	"eigene-": "prefix of an ID",
	"Wort+Zahl+Symbol, z. B. Kuehlschrank-42!": "never shown",
}

// Every German text of the Go code has a translation. To add one: write it
// into i18n/de.json and en.json under "server", values as {a}, {b} ….
func TestServerTextsAreInTheCatalog(t *testing.T) {
	de, _ := LoadFlat("../../i18n/de.json")
	en, _ := LoadFlat("../../i18n/en.json")
	have := map[string]bool{}
	for k, v := range de {
		if strings.HasPrefix(k, "server.") {
			have[v] = true
		}
	}
	uses, err := ServerTexts("..", de, en)
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) < 1000 {
		t.Fatalf("only %d texts found, the scan is broken", len(uses))
	}
	for _, u := range uses {
		if _, skip := notTranslated[u.Text]; !skip && !have[u.Text] {
			t.Errorf("%s: no entry under \"server\" in i18n/de.json: %q", u.Pos, u.Text)
		}
	}
}
