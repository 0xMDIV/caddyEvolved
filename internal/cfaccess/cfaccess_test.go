package cfaccess

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testAUD = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"

// TestKit signs tokens like Cloudflare Access does.
type TestKit struct {
	Key *rsa.PrivateKey
	Kid string
	Srv *httptest.Server
}

func NewTestKit(t *testing.T) *TestKit {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	kit := &TestKit{Key: k, Kid: "kid-1"}
	kit.Srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e := big.NewInt(int64(k.E)).Bytes()
		fmt.Fprintf(w, `{"keys":[{"kid":%q,"kty":"RSA","alg":"RS256","use":"sig","e":%q,"n":%q}]}`, kit.Kid,
			base64.RawURLEncoding.EncodeToString(e), base64.RawURLEncoding.EncodeToString(k.N.Bytes()))
	}))
	t.Cleanup(kit.Srv.Close)
	return kit
}

func (k *TestKit) Token(claims map[string]any, alg string) string {
	h, _ := json.Marshal(map[string]any{"alg": alg, "kid": k.Kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, k.Key, crypto.SHA256, sum[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerify(t *testing.T) {
	kit := NewTestKit(t)
	v := New()
	v.CertsURL = func(string) string { return kit.Srv.URL }
	now := time.Now()
	good := map[string]any{"iss": Issuer("homelab"), "aud": []string{testAUD}, "exp": now.Add(time.Hour).Unix(), "nbf": now.Add(-time.Minute).Unix(), "email": "anna@example.com"}
	if err := v.Verify(context.Background(), kit.Token(good, "RS256"), "homelab", testAUD); err != nil {
		t.Fatalf("gültig abgelehnt: %v", err)
	}
	with := func(k string, val any) map[string]any {
		c := map[string]any{}
		for a, b := range good {
			c[a] = b
		}
		c[k] = val
		return c
	}
	for name, tok := range map[string]string{
		"abgelaufen":   kit.Token(with("exp", now.Add(-time.Minute).Unix()), "RS256"),
		"fremdes Team": kit.Token(with("iss", Issuer("other")), "RS256"),
		"falsche AUD":  kit.Token(with("aud", "deadbeef"), "RS256"),
		"noch nicht":   kit.Token(with("nbf", now.Add(time.Hour).Unix()), "RS256"),
		"alg none":     strings.SplitN(kit.Token(good, "none"), ".", 3)[0] + "." + strings.SplitN(kit.Token(good, "none"), ".", 3)[1] + ".",
		"Müll":         "abc",
		"verfälscht":   tamper(kit.Token(good, "RS256")),
	} {
		if err := v.Verify(context.Background(), tok, "homelab", testAUD); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	// aud as a plain string is accepted too.
	if err := v.Verify(context.Background(), kit.Token(with("aud", testAUD), "RS256"), "homelab", testAUD); err != nil {
		t.Errorf("aud als String: %v", err)
	}
}

func tamper(tok string) string {
	p := strings.Split(tok, ".")
	body, _ := base64.RawURLEncoding.DecodeString(p[1])
	body = []byte(strings.Replace(string(body), "anna", "eve!", 1))
	p[1] = base64.RawURLEncoding.EncodeToString(body)
	return strings.Join(p, ".")
}

func TestValidSettings(t *testing.T) {
	if !ValidTeam("homelab") || ValidTeam("Home Lab") || !ValidAUD(testAUD) || ValidAUD("xyz") {
		t.Error("Formprüfung")
	}
}
