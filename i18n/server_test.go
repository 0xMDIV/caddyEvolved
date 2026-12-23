package i18n

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestServerText(t *testing.T) {
	for in, want := range map[string]string{
		"Login erforderlich":                            "Login required",
		"Backup nacht.tar.gz erstellt":                  "Backup nacht.tar.gz created",
		"Backend von 10.0.0.1: nicht erreichbar":        "Backend of 10.0.0.1: not reachable", // the filled-in part is a text of its own
		"  bitte eine Nummer von 1 bis 4":               "  please a number from 1 to 4",
		"WAF: Regel-ID 12 ungültig\nLogin erforderlich": "WAF: rule ID 12 is invalid\nLogin required",
		// The most specific pattern wins ("{a} gesperrt" fits too).
		"Angriff erkannt: 7 Adressen gesperrt": "Attack detected: 7 addresses banned",
		// Whatever is not ours stays exactly as it is.
		"dial tcp 10.0.0.1:80: connection refused": "dial tcp 10.0.0.1:80: connection refused",
		"Mein Fotoalbum": "Mein Fotoalbum",
		"":               "",
	} {
		if got := ServerText("en", in); got != want {
			t.Errorf("ServerText(%q) = %q, want %q", in, got, want)
		}
		if got := ServerText("de", in); got != in {
			t.Errorf("de: %q became %q", in, got)
		}
	}
}

func TestServerJSON(t *testing.T) {
	in := `{"error":"Login erforderlich","details":["WAF: Regel-ID 12 ungültig","x"],"site":{"id":"Login erforderlich","n":1.50},"hint":null,"list":[{"detail":"nicht erreichbar"}]}`
	got := string(ServerJSON("en", []byte(in), func(parent, key string) bool {
		return key == "error" || key == "details" || key == "detail" || key == "hint"
	}))
	want := `{"error":"Login required","details":["WAF: rule ID 12 is invalid","x"],"site":{"id":"Login erforderlich","n":1.50},"hint":null,"list":[{"detail":"not reachable"}]}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if !json.Valid([]byte(got)) {
		t.Error("invalid JSON")
	}
}

func TestTerminalWriter(t *testing.T) {
	var b bytes.Buffer
	w := TerminalWriter("en", &b)
	for in, want := range map[string]string{
		"  ✖ caddyEvolved ist hier nicht installiert":                                                   "  ✖ caddyEvolved is not installed here",
		"  backup      Konfiguration sichern (Sites, Access Lists, Zugangsdaten, optional Zertifikate)": "  backup      Back up the configuration (sites, access lists, credentials, optionally certificates)",
		"  3) Fertiges Paket (bundle) – nicht wählbar (kommt in einer späteren Version)":                "  3) Ready-made package (bundle) – cannot be chosen (comes in a later version)",
	} {
		if got := TerminalText("en", in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	in := "  \x1b[32m✔ Backup erstellt\x1b[0m\n  install     Caddy + WebUI einrichten (interaktiv oder unbeaufsichtigt)\n  \"error\": \"Login erforderlich\"\n"
	if n, err := w.Write([]byte(in)); n != len(in) || err != nil {
		t.Fatalf("Write = %d, %v (callers compare n with their own length)", n, err)
	}
	want := "  \x1b[32m✔ Backup created\x1b[0m\n  install     Set up Caddy + WebUI (interactive or unattended)\n  \"error\": \"Login erforderlich\"\n"
	if b.String() != want {
		t.Errorf("got %q\nwant %q", b.String(), want)
	}
}

func BenchmarkServerTextMiss(b *testing.B) {
	s := strings.Repeat("GET /api/sites ", 6)
	for b.Loop() {
		ServerText("en", s)
	}
}
