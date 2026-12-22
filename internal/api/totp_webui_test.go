package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/auth"
)

func TestTOTPFlowAPI(t *testing.T) {
	s, do, _ := aiServer(t)
	code, out := do("POST", "/api/auth/totp/setup", `{"password":"falsch"}`)
	if code != 403 {
		t.Fatalf("ohne Passwort: %d", code)
	}
	code, out = do("POST", "/api/auth/totp/setup", `{"password":"Sehr-Geheim-123!"}`)
	secret, _ := out["secret"].(string)
	if code != 200 || secret == "" || !strings.HasPrefix(out["uri"].(string), "otpauth://totp/") {
		t.Fatalf("%d %v", code, out)
	}
	code, out = do("POST", "/api/auth/totp/confirm", `{"code":"`+auth.TOTPCode(secret, time.Now())+`"}`)
	if rc, _ := out["recoveryCodes"].([]any); code != 200 || len(rc) != 10 {
		t.Fatalf("%d %v", code, out)
	}
	recovery := out["recoveryCodes"].([]any)
	// The login screen learns that a code is needed; password alone fails.
	_, info := do("GET", "/api/version", "")
	if info["totp"] != true {
		t.Error("info.totp fehlt")
	}
	code, _ = do("POST", "/api/login", `{"password":"Sehr-Geheim-123!"}`)
	if code != 401 {
		t.Errorf("Login ohne Code: %d", code)
	}
	next := auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	code, _ = do("POST", "/api/login", `{"password":"Sehr-Geheim-123!","code":"`+next+`"}`)
	if code != 200 {
		t.Errorf("Login mit Code: %d", code)
	}
	// Replacing the second factor needs the old one, not only the password.
	if code, _ = do("POST", "/api/auth/totp/setup", `{"password":"Sehr-Geheim-123!"}`); code != 403 {
		t.Errorf("zweiter Faktor ohne alten Code ersetzt: %d", code)
	}
	rec := recovery[0].(string)
	code, out = do("POST", "/api/auth/totp/setup", `{"password":"Sehr-Geheim-123!","code":"`+rec+`"}`)
	q, _ := out["qr"].(map[string]any)
	if code != 200 || q["size"] == nil || !strings.HasPrefix(q["path"].(string), "M0 0h7v1h-7z") {
		t.Fatalf("mit Wiederherstellungs-Code: %d %v", code, out)
	}
	if !s.Auth.TOTPEnabled() {
		t.Error("alter Faktor schon vor der Bestätigung weg")
	}
	// The same for a passkey, which logs in without any code.
	if code, _ = do("POST", "/api/auth/passkeys/begin", `{"password":"Sehr-Geheim-123!"}`); code != 403 {
		t.Errorf("Passkey ohne zweiten Faktor: %d", code)
	}
	// Turning it off takes a code and no password; the session alone or the
	// password alone do not.
	for _, bad := range []string{`{}`, `{"code":"000000"}`, `{"password":"Sehr-Geheim-123!"}`} {
		if code, _ = do("POST", "/api/auth/totp/disable", bad); code != 403 && code != 400 || !s.Auth.TOTPEnabled() {
			t.Errorf("ausgeschaltet mit %s: %d", bad, code)
		}
	}
	rec = recovery[1].(string)
	if code, out = do("POST", "/api/auth/totp/disable", `{"code":"`+rec+`"}`); code != 200 || s.Auth.TOTPEnabled() {
		t.Errorf("mit Code ausschalten: %d %v", code, out)
	}
}

func TestPasskeyAPI(t *testing.T) {
	s, do, read := aiServer(t)
	code, out := do("GET", "/api/auth/passkeys", "")
	if code != 200 || out["possible"] != true || out["host"] != "example.com" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ = do("POST", "/api/auth/passkeys/begin", `{"password":"falsch"}`); code != 403 {
		t.Errorf("ohne Passwort: %d", code)
	}
	code, out = do("POST", "/api/auth/passkeys/begin", `{"password":"Sehr-Geheim-123!"}`)
	if code != 200 || out["id"] == "" || out["options"] == nil {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ = do("POST", "/api/auth/passkeys/finish", `{"id":"`+out["id"].(string)+`","name":"x","answer":{}}`); code != 400 {
		t.Errorf("leere Antwort: %d", code)
	}
	if code, _ = do("POST", "/api/login/passkey/begin", `{}`); code != 404 {
		t.Errorf("Login ohne Passkey: %d", code)
	}
	if code, _ = do("POST", "/api/login/passkey/finish", `{"id":"x","answer":{}}`); code != 401 {
		t.Errorf("erfundene Antwort: %d", code)
	}
	_ = s
	_ = read
}

func TestWebUICustomCert(t *testing.T) {
	s, do, _ := aiServer(t)
	os.MkdirAll(s.Paths.Etc, 0o755)
	certPEM, keyPEM, err := s.generateCert()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"cert": string(certPEM), "key": string(keyPEM)})
	code, out := do("PUT", "/api/webui/cert", string(body))
	if code != 200 || out["customCert"] != true {
		t.Fatalf("%d %v", code, out)
	}
	// ensureCert keeps it.
	got, _, err := s.ensureCert()
	if err != nil || string(got) != string(certPEM) {
		t.Error("eigenes Zertifikat ersetzt")
	}
	code, _ = do("PUT", "/api/webui/cert", `{"cert":"x","key":"y"}`)
	if code != 400 {
		t.Errorf("Müll angenommen: %d", code)
	}
	code, out = do("PUT", "/api/webui/bind", `{"bind":"8.8.8.8"}`)
	if code != 400 {
		t.Errorf("fremde Adresse: %d %v", code, out)
	}
	code, out = do("PUT", "/api/webui/bind", `{"bind":"127.0.0.1"}`)
	if code != 200 {
		t.Errorf("bind: %d %v", code, out)
	}
	code, out = do("DELETE", "/api/webui/cert", "")
	if code != 200 || s.hasCustomCert() {
		t.Errorf("zurück auf selbstsigniert: %d %v", code, out)
	}
}

// The published site must reach the daemon wherever it listens: loopback
// serves plain HTTP, a fixed address does not answer on 127.0.0.1.
func TestWebUIUpstreamFollowsBind(t *testing.T) {
	for _, c := range []struct {
		bind string
		addr string
		tls  bool
	}{
		{"0.0.0.0", "127.0.0.1:8484", true},
		{"::", "127.0.0.1:8484", true},
		{"127.0.0.1", "127.0.0.1:8484", false},
		{"192.168.10.28", "192.168.10.28:8484", true},
	} {
		s := &Server{Bind: c.bind, Port: 8484}
		addr, tls := s.webUIUpstream()
		if addr != c.addr || tls != c.tls {
			t.Errorf("%s: %s tls=%v, erwartet %s tls=%v", c.bind, addr, tls, c.addr, c.tls)
		}
	}
}
