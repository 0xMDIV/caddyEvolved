package auth

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 secret "12345678901234567890".
func TestTOTPVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := TOTPCode(secret, time.Unix(ts, 0)); got != want {
			t.Errorf("%d: %s, erwartet %s", ts, got, want)
		}
	}
}

func TestTOTPLogin(t *testing.T) {
	s, _ := LoadStore(filepath.Join(t.TempDir(), "auth.json"))
	s.SetPassword("Sehr-Geheim-123!")
	secret, uri, err := s.BeginTOTP("caddyEvolved", "admin@host")
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/caddyEvolved:admin@host?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("%s %v", uri, err)
	}
	if s.TOTPEnabled() {
		t.Fatal("vor der Bestätigung aktiv")
	}
	if _, err := s.ConfirmTOTP("000000"); err == nil {
		t.Fatal("falscher Code bestätigt")
	}
	codes, err := s.ConfirmTOTP(TOTPCode(secret, time.Now()))
	if err != nil || len(codes) != 10 || !s.TOTPEnabled() {
		t.Fatalf("%v %v", codes, err)
	}
	// Password alone is not enough any more.
	if _, err := s.Login("Sehr-Geheim-123!", "ua", "203.0.113.1", time.Hour); err == nil {
		t.Fatal("ohne Code angemeldet")
	}
	// The confirmation code was used: next step only (or a recovery code).
	next := TOTPCode(secret, time.Now().Add(30*time.Second))
	if _, err := s.LoginWithCode("Sehr-Geheim-123!", next, "ua", "203.0.113.2", time.Hour); err != nil {
		t.Fatalf("mit Code: %v", err)
	}
	if _, err := s.LoginWithCode("Sehr-Geheim-123!", next, "ua", "203.0.113.3", time.Hour); err == nil {
		t.Error("Code zweimal angenommen")
	}
	if _, err := s.LoginWithCode("falsch", next, "ua", "203.0.113.4", time.Hour); err == nil {
		t.Error("falsches Passwort mit Code")
	}
	// A recovery code works once.
	if _, err := s.LoginWithCode("Sehr-Geheim-123!", strings.ToUpper(codes[0]), "ua", "203.0.113.5", time.Hour); err != nil {
		t.Fatalf("Wiederherstellungs-Code: %v", err)
	}
	if _, err := s.LoginWithCode("Sehr-Geheim-123!", codes[0], "ua", "203.0.113.6", time.Hour); err == nil {
		t.Error("Wiederherstellungs-Code zweimal")
	}
	if s.RecoveryLeft() != 9 {
		t.Errorf("übrig %d", s.RecoveryLeft())
	}
	// Survives a reload.
	s2, _ := LoadStore(s.path)
	if !s2.TOTPEnabled() {
		t.Error("nach Neuladen aus")
	}
	if err := s.DisableTOTP(); err != nil || s.TOTPEnabled() {
		t.Error("abschalten")
	}
	if _, err := s.Login("Sehr-Geheim-123!", "ua", "203.0.113.7", time.Hour); err != nil {
		t.Errorf("nach Abschalten: %v", err)
	}
}
