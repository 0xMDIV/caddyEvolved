package sitelogin

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"caddyevolved/internal/auth"
)

func hashOf(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	users := []User{{"oma", hashOf(t, "geheim-1")}, {"opa", hashOf(t, "geheim-2")}}
	first, err := s.Password("a", "l", "oma", "geheim-1", "203.0.113.1", users)
	if err != nil || !first.Enroll || first.Secret == "" {
		t.Fatal(first, err)
	}
	if _, c, err := s.Code(first.Token, "a", "l", "000000"); !errors.Is(err, ErrCode) || c.Secret != first.Secret {
		t.Fatal("falscher Code:", err)
	}
	if s.Enrolled("l", "oma") {
		t.Error("ohne bestätigten Code eingerichtet")
	}
	if _, _, err := s.Code(first.Token, "b", "l", auth.TOTPCode(first.Secret, now)); !errors.Is(err, ErrExpired) {
		t.Error("andere Site:", err)
	}
	late, _ := s.Password("a", "l", "oma", "geheim-1", "203.0.113.2", users)
	tok, _, err := s.Code(first.Token, "a", "l", auth.TOTPCode(first.Secret, now))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Code(late.Token, "a", "l", auth.TOTPCode(late.Secret, now)); !errors.Is(err, ErrExpired) {
		t.Error("zweite Einrichtung ersetzt die erste:", err)
	}
	s, err = Open(path) // sessions survive a restart
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	if u, ok := s.Session(tok, "a", "l", users); !ok || u != "oma" {
		t.Fatal("nicht angemeldet")
	}
	for name, ok := range map[string]bool{
		"andere Site":    second(s.Session(tok, "b", "l", users)),
		"andere Liste":   second(s.Session(tok, "a", "m", users)),
		"Benutzer weg":   second(s.Session(tok, "a", "l", users[1:])),
		"neues Passwort": second(s.Session(tok, "a", "l", []User{{"oma", hashOf(t, "neu-neu-1")}})),
		"erfunden":       second(s.Session("x", "a", "l", users)),
		"leer":           second(s.Session("", "a", "l", users)),
	} {
		if ok {
			t.Errorf("%s: angemeldet", name)
		}
	}
	again, err := s.Password("a", "l", "oma", "geheim-1", "203.0.113.1", users)
	if err != nil || again.Enroll || again.Secret != "" {
		t.Fatal("zweite Anmeldung zeigt das Geheimnis", again, err)
	}
	if _, _, err := s.Code(again.Token, "a", "l", auth.TOTPCode(first.Secret, now)); !errors.Is(err, ErrCode) {
		t.Error("Code zweimal benutzt:", err)
	}
	now = now.Add(SessionTTL + time.Minute)
	if second(s.Session(tok, "a", "l", users)) {
		t.Error("nach Ablauf angemeldet")
	}
	if ok, err := s.Reset("l", "oma"); !ok || err != nil || s.Enrolled("l", "oma") {
		t.Error("zurücksetzen:", ok, err)
	}
}

func second(_ string, ok bool) bool { return ok }

func TestGuessingIsLimited(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "x.json"))
	now := time.Now()
	s.now = func() time.Time { return now }
	users := []User{{"oma", hashOf(t, "geheim-1")}}
	for range freeTries {
		if _, err := s.Password("a", "l", "oma", "falsch", "2001:db8::1", users); !errors.Is(err, ErrWrong) {
			t.Fatal(err)
		}
	}
	if _, err := s.Password("a", "l", "oma", "geheim-1", "2001:db8::2", users); !errors.Is(err, ErrLocked) {
		t.Error("gleiches Netz nicht gesperrt:", err)
	}
	c, err := s.Password("a", "l", "oma", "geheim-1", "203.0.113.9", users)
	if err != nil {
		t.Fatal(err)
	}
	for range freeTries {
		s.Code(c.Token, "a", "l", "000000")
	}
	if _, _, err := s.Code(c.Token, "a", "l", auth.TOTPCode(c.Secret, now)); !errors.Is(err, ErrLocked) {
		t.Error("Codes unbegrenzt raten:", err)
	}
	now = now.Add(2 * time.Minute)
	if _, _, err := s.Code(c.Token, "a", "l", auth.TOTPCode(c.Secret, now)); err != nil {
		t.Error("nach der Sperre:", err)
	}
	if err := s.Keep("l", nil); err != nil || s.Enrolled("l", "oma") || len(s.Sessions) != 0 {
		t.Error("gelöschter Benutzer bleibt eingerichtet")
	}
}

func TestDamagedFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := Open(path); err == nil {
		t.Error("kaputte Datei wie leer behandelt")
	}
}
