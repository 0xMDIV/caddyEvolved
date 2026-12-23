package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"caddyevolved/internal/events"
)

// The tests compare with the texts of the code.
func TestMain(m *testing.M) {
	fallbackLanguage = "de"
	os.Exit(m.Run())
}

func TestAnswersFollowTheLanguage(t *testing.T) {
	s, _, write := testServer(t)
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: true, Summary: "Backup a.tar.gz erstellt"})
	get := func(method, path, lang, token, body string) string {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if lang != "" {
			r.Header.Set("X-CaddyEvolved-Lang", lang)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Body.String()
	}
	if got := get("GET", "/api/sites", "en", "", ""); !strings.Contains(got, "Login required") {
		t.Errorf("en: %s", got)
	}
	if got := get("GET", "/api/sites", "de", "", ""); !strings.Contains(got, "Login erforderlich") {
		t.Errorf("de: %s", got)
	}
	if got := get("GET", "/api/firewall", "en", write, ""); !strings.Contains(got, "free to use") || strings.Contains(got, "frei nutzbar") {
		t.Errorf("lists: %.300s", got)
	}

	const own = `{"enabled":true,"customLists":[{"id":"eigene-1","name":"Datei hochgeladen, Login erforderlich","url":"https://lists.example.com/a.txt"}]}`
	get("PUT", "/api/firewall", "en", write, own)
	if got := get("GET", "/api/firewall", "en", write, ""); strings.Contains(got, "eigene-1") && !strings.Contains(got, "Datei hochgeladen") {
		t.Errorf("own list renamed: %.300s", got)
	}

	// What the user typed stays, even if it reads like one of our texts.
	if got := get("POST", "/api/sites", "en", write, `{"id":"st","enabled":false,"domains":["st.example.com"],"mode":"status","statusPage":{"title":"Dienst nicht verfügbar","sites":[]}}`); strings.Contains(got, "Service not available") {
		t.Errorf("user text translated: %s", got)
	}
	if got := get("GET", "/api/sites", "en", write, ""); strings.Contains(got, "Service not available") {
		t.Errorf("user text translated: %s", got)
	}

	// The audit wrapper of a mutating call keeps the language.
	if got := get("POST", "/api/sites", "en", write, `{"id":"!!","domains":["a.example.com"],"mode":"proxy","upstreams":["a:1"]}`); !strings.Contains(got, "ID: only a-z") {
		t.Errorf("mutation: %s", got)
	}
}

func TestLanguageWriterStreams(t *testing.T) {
	s, _, _ := testServer(t)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/events/stream", nil)
	r.Header.Set("X-CaddyEvolved-Lang", "en")
	w := s.withLanguage(rec, r)
	if _, ok := w.(http.Flusher); !ok {
		t.Fatal("no Flusher: the event stream would answer 501")
	}
	sendEvent(w, events.Event{Kind: events.KindAuth, Summary: "Angemeldet"})
	if !strings.Contains(rec.Body.String(), "Signed in") {
		t.Error(rec.Body.String())
	}
}

func TestAlarmsFollowTheServerLanguage(t *testing.T) {
	s, _, _ := testServer(t)
	if err := os.MkdirAll(s.Paths.Etc, 0o755); err != nil {
		t.Fatal(err)
	}
	var got alarmMessage
	s.alarms.send = func(_ context.Context, _ AlarmTarget, m alarmMessage) error { got = m; return nil }
	m := alarmMessage{Kind: "cert", Summary: "Zertifikat a.example.com läuft in 5 Tagen ab"}
	for lang, want := range map[string]string{"en": "Certificate a.example.com expires in 5 days", "de": m.Summary} {
		if err := os.WriteFile(s.uiPrefsFile(), []byte(`{"defaultLanguage":"`+lang+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if errs := s.deliverAlarm(t.Context(), []AlarmTarget{{ID: "x", Kind: "ntfy"}}, m); len(errs) > 0 || got.Summary != want {
			t.Errorf("%s: %v %q", lang, errs, got.Summary)
		}
	}
}
