package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUIPrefsAndRequestLanguage(t *testing.T) {
	s, read, write := testServer(t)
	call := func(method, body, token string) (int, map[string]any) {
		req := httptest.NewRequest(method, "/api/ui/prefs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-CaddyEvolved", "1")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := call(http.MethodGet, "", read)
	if code != 200 || out["defaultLanguage"] != "en" || out["language"] != "" {
		t.Fatalf("Standard: %d %v", code, out)
	}
	if code, out = call(http.MethodPut, `{"language":"xx"}`, write); code != 400 || out["code"] != "unknownLanguage" || out["message"] != "Unknown language." {
		t.Fatalf("unbekannte Sprache: %d %v", code, out)
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	if got := s.requestLanguage(r); got != "de" {
		t.Errorf("Accept-Language de: %s", got)
	}
	r.Header.Set("Accept-Language", "fr-FR")
	if got := s.requestLanguage(r); got != "en" {
		t.Errorf("fr ohne Katalog: %s", got)
	}

	if code, out = call(http.MethodPut, `{"language":"de","defaultLanguage":"de"}`, write); code != 200 || out["language"] != "de" {
		t.Fatalf("speichern: %d %v", code, out)
	}
	r.Header.Set("Accept-Language", "en-US")
	if got := s.requestLanguage(r); got != "de" {
		t.Errorf("gespeicherte Wahl schlägt Browser: %s", got)
	}
	r.Header.Set("X-CaddyEvolved-Lang", "en")
	if got := s.requestLanguage(r); got != "en" {
		t.Errorf("UI-Header schlägt alles: %s", got)
	}
}
