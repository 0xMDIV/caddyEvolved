//go:build integration

package sites

import (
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

	"caddyevolved/internal/cfaccess"
)

const itAUD = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"

// Acceptance D18 (Access): with a valid Access token → 200; without, with
// an expired or foreign token → 403. Without AOP / only-via-edge the site
// is closed.
func TestIntegrationCFAccess(t *testing.T) {
	bin := integrationBins(t)[0]
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"keys":[{"kid":"k1","kty":"RSA","e":%q,"n":%q}]}`,
			base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()), base64.RawURLEncoding.EncodeToString(key.N.Bytes()))
	}))
	defer certs.Close()
	v := cfaccess.New()
	v.CertsURL = func(string) string { return certs.URL }
	// Stands in for caddyEvolved's /api/cf-access/verify.
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/cf-access/verify" || r.URL.Query().Get("site") != "priv" {
			w.WriteHeader(404)
			return
		}
		if err := v.Verify(r.Context(), r.Header.Get(cfaccess.Header), "homelab", itAUD); err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
	}))
	defer verify.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("privat")) }))
	defer backend.Close()

	sign := func(claims map[string]any) string {
		h, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1"})
		p, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		sum := sha256.Sum256([]byte(in))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	now := time.Now()
	good := sign(map[string]any{"iss": cfaccess.Issuer("homelab"), "aud": []string{itAUD}, "exp": now.Add(time.Hour).Unix()})
	expired := sign(map[string]any{"iss": cfaccess.Issuer("homelab"), "aud": []string{itAUD}, "exp": now.Add(-time.Hour).Unix()})
	foreign := sign(map[string]any{"iss": cfaccess.Issuer("homelab"), "aud": []string{strings.Repeat("a", 64)}, "exp": now.Add(time.Hour).Unix()})

	start := func(edge bool) string {
		port := freePort(t)
		s := Site{ID: "priv", Domains: []string{fmt.Sprintf(":%d", port)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true,
			CFAccess: &CFAccess{Team: "homelab", AUD: itAUD}}
		if edge {
			s.EdgeOnly = &EdgeOnly{Enabled: true, Networks: []string{"127.0.0.0/8"}}
		}
		s.Normalize()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		return startCaddy(t, bin, t.TempDir(), RenderWith(s, nil, Options{CFAccessVerify: verify.URL}), port)
	}
	get := func(base, tok string) int {
		req, _ := http.NewRequest("GET", base+"/", nil)
		if tok != "" {
			req.Header.Set(cfaccess.Header, tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	base := start(true)
	for name, c := range map[string]struct {
		tok  string
		want int
	}{"gültig": {good, 200}, "ohne": {"", 403}, "abgelaufen": {expired, 403}, "fremde App": {foreign, 403}, "Müll": {"x.y.z", 403}} {
		if got := get(base, c.tok); got != c.want {
			t.Errorf("%s: %d, erwartet %d", name, got, c.want)
		}
	}
	// Without AOP / only-via-edge the header could be forged: closed.
	if got := get(start(false), good); got != 403 {
		t.Errorf("ohne Origin-Schutz: %d, erwartet 403 (fail-closed)", got)
	}
}
