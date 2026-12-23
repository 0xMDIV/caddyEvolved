package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/ai"
)

// pushService is the browser's push service and the browser in one.
type pushService struct {
	*httptest.Server
	key    *ecdh.PrivateKey
	auth   []byte
	got    chan pushMessage
	status int
}

func newPushService(t *testing.T) *pushService {
	p := &pushService{auth: []byte("0123456789abcdef"), got: make(chan pushMessage, 20), status: 201}
	p.key, _ = ecdh.P256().GenerateKey(rand.Reader)
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.status != 201 {
			w.WriteHeader(p.status)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "vapid t=") || r.Header.Get("TTL") == "" {
			t.Errorf("Kopfzeilen: %v", r.Header)
		}
		b, _ := io.ReadAll(r.Body)
		salt, pub, ct := b[:16], b[21:86], b[86:]
		other, err := ecdh.P256().NewPublicKey(pub)
		if err != nil {
			t.Error(err)
			return
		}
		sh, _ := p.key.ECDH(other)
		ikm, _ := hkdf.Key(sha256.New, sh, p.auth, "WebPush: info\x00"+string(p.key.PublicKey().Bytes())+string(pub), 32)
		cek, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
		nonce, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
		blk, _ := aes.NewCipher(cek)
		g, _ := cipher.NewGCM(blk)
		plain, err := g.Open(nil, nonce, ct, nil)
		var m pushMessage
		if err != nil || json.Unmarshal(plain[:len(plain)-1], &m) != nil {
			t.Errorf("nicht lesbar: %v", err)
		}
		p.got <- m
		w.WriteHeader(201)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *pushService) subscription() string {
	e := base64.RawURLEncoding.EncodeToString
	return `{"name":"Handy","subscription":{"endpoint":"` + p.URL + `/geheim","keys":{"p256dh":"` + e(p.key.PublicKey().Bytes()) + `","auth":"` + e(p.auth) + `"}}}`
}

func (p *pushService) next(t *testing.T) pushMessage {
	t.Helper()
	select {
	case m := <-p.got:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("keine Push-Nachricht")
		return pushMessage{}
	}
}

// Acceptance J5: the test arrives, a proposal is approved from the message.
func TestPush(t *testing.T) {
	s, do := agentServer(t, agentConfig{Level: AgentPropose},
		ai.Message{Role: ai.RoleAssistant, Text: "Scanner sperren.", Calls: []ai.ToolCall{
			tc("1", "ban_ip", `{"ip":"203.0.113.9","hours":48,"reason":"Scanner"}`),
			tc("2", "update_firewall", `{"enabled":false}`),
		}},
		ai.Message{Role: ai.RoleAssistant, Text: "Bericht."},
		ai.Message{Role: ai.RoleAssistant, Text: "Fertig."})
	p := newPushService(t)
	s.push.client = p.Client()
	if code, _ := do("POST", "/api/push/test", `{}`); code != 400 {
		t.Errorf("Test ohne Gerät: %d", code)
	}
	if code, out := do("GET", "/api/push", ""); code != 200 || len(out["publicKey"].(string)) != 87 || out["key"] != nil {
		t.Fatalf("Schlüssel: %d %v", code, out)
	}
	if code, out := do("POST", "/api/push", p.subscription()); code != 200 {
		t.Fatalf("anmelden: %d %v", code, out)
	}
	do("POST", "/api/push", p.subscription()) // again: not a second device
	if n := len(s.loadPush().Devices); n != 1 {
		t.Fatalf("%d Geräte", n)
	}
	if code, out := do("POST", "/api/push/test", `{}`); code != 200 || p.next(t).Tag != "test" {
		t.Fatalf("Test: %d %v", code, out)
	}

	id, err := s.startAgentRun("manual", "x")
	if err != nil {
		t.Fatal(err)
	}
	waitRun(t, s, id)
	ban, fw := p.next(t), p.next(t)
	if !strings.Contains(ban.Title, "ban_ip") || !strings.Contains(ban.Body, "203.0.113.9") || len(ban.Actions) != 2 || ban.Decide == "" {
		t.Fatalf("Vorschlag: %+v", ban)
	}
	if fw.Decide != "" || len(fw.Actions) != 0 || !strings.HasPrefix(fw.URL, "/ai?chat=") {
		t.Errorf("Schutz abschalten per Benachrichtigung: %+v", fw)
	}
	if code, out := do("POST", ban.Decide, `{"approve":true}`); code != 200 {
		t.Fatalf("freigeben: %d %v", code, out)
	}
	if b := s.Bans.List(); len(b) != 1 || b[0].IP != "203.0.113.9" {
		t.Errorf("nicht gesperrt: %+v", b)
	}

	// Alarms reach the device without any other target.
	if code, out := do("PUT", "/api/alerts", `{"targets":[],"occasions":{"backend":true},"cooldownMin":60}`); code != 200 {
		t.Fatal(code, out)
	}
	s.raiseAlarm(AlarmBackend, "x", false, "Backend von x antwortet nicht", strings.Repeat("ä", 5000))
	if m := p.next(t); !strings.Contains(m.Title, "Backend von x") {
		t.Errorf("Alarm: %+v", m)
	}

	p.status = http.StatusGone
	do("POST", "/api/push/test", `{}`)
	if len(s.loadPush().Devices) != 0 {
		t.Error("abgemeldetes Gerät bleibt")
	}
}
