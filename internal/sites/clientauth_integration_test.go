//go:build integration

package sites

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Acceptance D18 (AOP): without a client certificate from the trusted CA
// the TLS handshake fails; with one (as Cloudflare presents it) → 200.
func TestIntegrationClientAuth(t *testing.T) {
	bin := integrationBins(t)[0]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Origin Pull CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "edge"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTpl, caCert, &cliKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	port, hport := freePort(t), freePort(t)
	s := Site{ID: "aop", Domains: []string{"localhost"}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSInternal, Enabled: true,
		ClientAuth: &ClientAuth{Mode: "custom", CA: caPEM}}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("\x00{\n\tadmin off\n\tskip_install_trust\n\thttps_port %d\n\thttp_port %d\n}\n\n%s", port, hport, RenderWith(s, nil, Options{}))
	base := startCaddy(t, bin, t.TempDir(), cfg, port)
	_ = base
	url := fmt.Sprintf("https://localhost:%d/", port)
	get := func(certs []tls.Certificate) (int, error) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", Certificates: certs}}}
		var err error
		for i := 0; i < 30; i++ { // caddy issues the internal certificate first
			var resp *http.Response
			resp, err = c.Get(url)
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode, nil
			}
			if strings.Contains(err.Error(), "certificate") && !strings.Contains(err.Error(), "internal error") {
				return 0, err
			}
			time.Sleep(200 * time.Millisecond)
		}
		return 0, err
	}
	if code, err := get([]tls.Certificate{{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}}); err != nil || code != 200 {
		t.Fatalf("mit Client-Zertifikat: %d %v", code, err)
	}
	if code, err := get(nil); err == nil {
		t.Fatalf("ohne Client-Zertifikat: Antwort %d statt gescheitertem Handshake", code)
	} else {
		t.Logf("ohne Zertifikat abgewiesen: %v", err)
	}
	// A certificate from another CA is refused too.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.CreateCertificate(rand.Reader, cliTpl, cliTpl, &otherKey.PublicKey, otherKey)
	if code, err := get([]tls.Certificate{{Certificate: [][]byte{otherDER}, PrivateKey: otherKey}}); err == nil {
		t.Fatalf("fremdes Zertifikat: Antwort %d", code)
	}
}

// The global Cloudflare CA renders into a config caddy accepts.
func TestIntegrationClientAuthCloudflareAdapts(t *testing.T) {
	bin := integrationBins(t)[0]
	dir := t.TempDir()
	s := Site{ID: "aop", Domains: []string{"vault.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:9"}, Enabled: true, ClientAuth: &ClientAuth{Mode: "cloudflare-global"}}
	s.Normalize()
	cfg := filepath.Join(dir, "Caddyfile")
	writeFile(t, cfg, "{\n\tadmin off\n}\n\n"+RenderWith(s, nil, Options{}))
	out, err := exec.Command(bin, "adapt", "--config", cfg, "--adapter", "caddyfile").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"mode":"require_and_verify"`) {
		t.Fatalf("%v\n%s", err, tailStr(string(out), 2000))
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}
