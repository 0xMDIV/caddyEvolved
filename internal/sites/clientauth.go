package sites

import (
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
)

// ClientAuth (D18) makes caddy require a client certificate in the TLS
// handshake – Cloudflare's Authenticated Origin Pulls: only connections
// that present a certificate signed by the trusted CA get through.
type ClientAuth struct {
	// Mode: "cloudflare-global" (Cloudflare's shared origin-pull CA) or
	// "custom" (own CA, e.g. a zone-specific AOP certificate's CA).
	Mode string `json:"mode"`
	// CA is the PEM of the trusted CA for "custom".
	CA string `json:"ca,omitempty"`
}

// cloudflareAOPCA is Cloudflare's global origin-pull CA
// (developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem,
// valid until 2029-11-01). Shared by every Cloudflare customer: it proves
// the connection comes from Cloudflare, not from your zone.
//
//go:embed cloudflare_aop_ca.pem
var cloudflareAOPCA string

func (c *ClientAuth) validate(tlsMode string) []string {
	if c == nil {
		return nil
	}
	var problems []string
	switch c.Mode {
	case "cloudflare-global":
	case "custom":
		if _, err := parseCAs(c.CA); err != nil {
			problems = append(problems, "Client-Zertifikat: "+err.Error())
		}
	default:
		problems = append(problems, "Client-Zertifikat: Art cloudflare-global oder custom")
	}
	if tlsMode == TLSOff {
		problems = append(problems, "Client-Zertifikat braucht HTTPS (TLS nicht aus)")
	}
	return problems
}

// parseCAs reads every certificate of a PEM bundle; at least one must be
// a CA.
func parseCAs(p string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(strings.TrimSpace(p))
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("nur Zertifikate (kein privater Schlüssel) einfügen")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("Zertifikat nicht lesbar: %v", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("PEM-Zertifikat der CA einfügen (-----BEGIN CERTIFICATE-----)")
	}
	ca := false
	for _, c := range out {
		ca = ca || c.IsCA
	}
	if !ca {
		return nil, fmt.Errorf("das Zertifikat ist keine CA")
	}
	return out, nil
}

// renderClientAuth is the client_auth block, indented for inside tls.
func renderClientAuth(c *ClientAuth) string {
	pemText := c.CA
	if c.Mode == "cloudflare-global" {
		pemText = cloudflareAOPCA
	}
	certs, err := parseCAs(pemText)
	if err != nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool inline {\n")
	for _, c := range certs {
		fmt.Fprintf(&b, "\t\t\t\ttrust_der %s\n", base64.StdEncoding.EncodeToString(c.Raw))
	}
	b.WriteString("\t\t\t}\n\t\t}\n")
	return b.String()
}

// withClientAuth puts the client_auth block into the site's tls directive.
func withClientAuth(tls string, c *ClientAuth) string {
	ca := renderClientAuth(c)
	if ca == "" {
		return tls
	}
	switch {
	case tls == "":
		return "\ttls {\n" + ca + "\t}\n"
	case tls == "\ttls internal\n":
		return "\ttls internal {\n" + ca + "\t}\n"
	case strings.HasSuffix(tls, "\t}\n"):
		return strings.TrimSuffix(tls, "\t}\n") + ca + "\t}\n"
	}
	return tls
}
