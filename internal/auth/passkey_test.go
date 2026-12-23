package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// device is a software authenticator, as Bitwarden is one.
type device struct {
	key     *ecdsa.PrivateKey
	id      []byte
	user    []byte
	flags   byte // user present 1, verified 4, backup eligible 8, backed up 16
	origin  string
	rp      string
	counter uint32
}

func newDevice(host string) *device {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &device{key: k, id: id, flags: 1 | 4 | 8 | 16, origin: "https://" + host, rp: host}
}

func (d *device) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(d.rp))
	f := d.flags
	if attested {
		f |= 0x40
	}
	out := append(h[:], f)
	out = binary.BigEndian.AppendUint32(out, d.counter)
	if attested {
		out = append(out, make([]byte, 16)...)
		out = append(out, 0, byte(len(d.id)))
		out = append(out, d.id...)
		pub, _ := d.key.PublicKey.Bytes() // 04 | x | y
		// COSE: {1:2, 3:-7, -1:1, -2:x, -3:y}
		out = append(out, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32)
		out = append(out, pub[1:33]...)
		out = append(out, 0x22, 0x58, 32)
		out = append(out, pub[33:]...)
	}
	return out
}

func (d *device) client(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": d.origin, "crossOrigin": false})
	return b
}

func field(t *testing.T, options any, path ...string) string {
	t.Helper()
	b, _ := json.Marshal(options)
	var v any
	json.Unmarshal(b, &v)
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	s, _ := v.(string)
	return s
}

func (d *device) create(t *testing.T, options any) []byte {
	d.user, _ = ub64(field(t, options, "publicKey", "user", "id"))
	ad := d.authData(true)
	obj := append([]byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x59}, byte(len(ad)>>8), byte(len(ad)))
	obj = append(obj, ad...)
	out, _ := json.Marshal(map[string]any{"id": b64(d.id), "rawId": b64(d.id), "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64(d.client("webauthn.create", field(t, options, "publicKey", "challenge"))), "attestationObject": b64(obj)}})
	return out
}

func (d *device) get(t *testing.T, options any) []byte {
	ad := d.authData(false)
	cd := d.client("webauthn.get", field(t, options, "publicKey", "challenge"))
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	out, _ := json.Marshal(map[string]any{"id": b64(d.id), "rawId": b64(d.id), "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64(d.user)}})
	return out
}

func login(t *testing.T, s *Store, host string, d *device) error {
	t.Helper()
	id, opts, err := s.BeginPasskeyLogin(host)
	if err != nil {
		return err
	}
	_, _, err = s.FinishPasskeyLogin(id, d.get(t, opts), "test", "198.51.100.1", time.Hour)
	return err
}

func TestPasskey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "auth.json")
	s, _ := LoadStore(file)
	s.SetPassword("Sehr-Geheim-123!")
	const host = "caddy.example.com:8443"
	d := newDevice("caddy.example.com:8443")
	d.rp = "caddy.example.com"

	for _, bad := range []string{"192.168.1.5:8484", "[fd00::1]:8484", ""} {
		if _, _, err := s.BeginPasskey(bad); !errors.Is(err, ErrPasskeyHost) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := s.BeginPasskeyLogin(host); !errors.Is(err, ErrNoPasskey) {
		t.Errorf("ohne Passkey: %v", err)
	}
	id, opts, err := s.BeginPasskey(host)
	if err != nil {
		t.Fatal(err)
	}
	if field(t, opts, "publicKey", "authenticatorSelection", "userVerification") != "required" || field(t, opts, "publicKey", "authenticatorSelection", "residentKey") != "required" {
		t.Error("Passkey ohne Pflicht zur Entsperrung")
	}
	reply := d.create(t, opts)
	if _, err := s.FinishPasskey(id, "Bitwarden", reply); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishPasskey(id, "nochmal", reply); err == nil {
		t.Error("Antwort zweimal angenommen")
	}

	// Survives a restart and logs in without password and code.
	s, err = LoadStore(file)
	if err != nil {
		t.Fatal(err)
	}
	if l := s.ListPasskeys(); len(l) != 1 || l[0].Name != "Bitwarden" || l[0].Host != "caddy.example.com" || !s.HasPasskey(host) || s.HasPasskey("other.example.com") {
		t.Fatalf("%+v", l)
	}
	if err := login(t, s, host, d); err != nil {
		t.Fatal(err)
	}
	if s.ListPasskeys()[0].LastUsed.IsZero() {
		t.Error("letzte Nutzung fehlt")
	}

	for name, change := range map[string]func(*device){
		"nicht entsperrt":   func(x *device) { x.flags &^= 4 },
		"andere Domain":     func(x *device) { x.origin, x.rp = "https://evil.example.net", "evil.example.net" },
		"anderer Ursprung":  func(x *device) { x.origin = "https://evil.example.net" },
		"ohne TLS":          func(x *device) { x.origin = "http://" + host },
		"fremder Schlüssel": func(x *device) { x.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
		"anderer Nutzer":    func(x *device) { x.user = []byte("x") },
		"unbekannte ID":     func(x *device) { x.id = []byte("0123456789abcdef") },
	} {
		x := *d
		change(&x)
		if login(t, s, host, &x) == nil {
			t.Errorf("angenommen: %s", name)
		}
	}
	// An answer counts once, and only for its own request.
	a, opts, _ := s.BeginPasskeyLogin(host)
	b, _, _ := s.BeginPasskeyLogin(host)
	reply = d.get(t, opts)
	if _, _, err := s.FinishPasskeyLogin(b, reply, "", "", time.Hour); err == nil {
		t.Error("Antwort auf eine andere Anfrage angenommen")
	}
	if _, _, err := s.FinishPasskeyLogin(a, reply, "", "", time.Hour); err != nil {
		t.Error(err)
	}
	if _, _, err := s.FinishPasskeyLogin(a, reply, "", "", time.Hour); err == nil {
		t.Error("Antwort zweimal angenommen")
	}

	if !s.RemovePasskey(s.ListPasskeys()[0].ID) || s.HasPasskey(host) {
		t.Error("nicht entfernt")
	}
	if login(t, s, host, d) == nil {
		t.Error("entfernter Passkey gilt noch")
	}
}

// The second factor cannot be guessed from the settings either.
func TestReauthLimitsGuesses(t *testing.T) {
	s, _ := LoadStore(filepath.Join(t.TempDir(), "auth.json"))
	s.SetPassword("Sehr-Geheim-123!")
	secret, _, _ := s.BeginTOTP("x", "y")
	if _, err := s.ConfirmTOTP(TOTPCode(secret, time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := s.Reauth("Sehr-Geheim-123!", ""); !errors.Is(err, ErrTOTPNeeded) {
		t.Error(err)
	}
	for range 5 {
		if err := s.Reauth("Sehr-Geheim-123!", "000000x"); !errors.Is(err, ErrTOTPWrong) {
			t.Fatal(err)
		}
	}
	next := TOTPCode(secret, time.Now().Add(30*time.Second))
	if err := s.Reauth("Sehr-Geheim-123!", next); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("unbegrenzt raten: %v", err)
	}
	// The login itself is not locked by that.
	if _, err := s.LoginWithCode("Sehr-Geheim-123!", next, "", "198.51.100.1", time.Hour); err != nil {
		t.Error(err)
	}
	if err := s.ResetSecondFactor(); err != nil || s.TOTPEnabled() {
		t.Error("nicht zurückgesetzt", err)
	}
}
