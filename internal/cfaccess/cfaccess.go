// Package cfaccess verifies Cloudflare Access JWTs (Cf-Access-Jwt-Assertion)
// the way Cloudflare documents it: RS256 signature against the team's
// public keys (https://<team>.cloudflareaccess.com/cdn-cgi/access/certs,
// matched by kid), iss = the team domain, aud contains the application's
// AUD tag, exp in the future, nbf not in the future.
package cfaccess

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Header carries the JWT to the origin.
const Header = "Cf-Access-Jwt-Assertion"

var reTeam = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var reAUD = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ValidTeam / ValidAUD check the settings' shape.
func ValidTeam(t string) bool { return reTeam.MatchString(t) }
func ValidAUD(a string) bool  { return reAUD.MatchString(a) }

// Issuer is the team domain the token must name.
func Issuer(team string) string { return "https://" + team + ".cloudflareaccess.com" }

// Verifier caches each team's keys.
type Verifier struct {
	mu   sync.Mutex
	keys map[string]teamKeys
	// CertsURL builds the keys URL; tests point it at a fake.
	CertsURL func(team string) string
	Client   *http.Client
	Now      func() time.Time
}

type teamKeys struct {
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// New returns a verifier for the real Cloudflare endpoints.
func New() *Verifier {
	return &Verifier{
		keys:     map[string]teamKeys{},
		CertsURL: func(team string) string { return Issuer(team) + "/cdn-cgi/access/certs" },
		Client:   &http.Client{Timeout: 10 * time.Second},
		Now:      time.Now,
	}
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Verify checks a token for team and aud.
func (v *Verifier) Verify(ctx context.Context, token, team, aud string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("kein JWT")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return errors.New("JWT-Kopf unlesbar")
	}
	var head struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &head) != nil || head.Alg != "RS256" || head.Kid == "" {
		return errors.New("JWT: nur RS256 mit kid")
	}
	key, err := v.key(ctx, team, head.Kid)
	if err != nil {
		return err
	}
	sig, err := b64(parts[2])
	if err != nil {
		return errors.New("Signatur unlesbar")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return errors.New("Signatur ungültig")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return errors.New("JWT-Inhalt unlesbar")
	}
	var claims struct {
		Iss string          `json:"iss"`
		Aud json.RawMessage `json:"aud"`
		Exp *float64        `json:"exp"`
		Nbf *float64        `json:"nbf"`
	}
	if err := json.Unmarshal(pb, &claims); err != nil {
		return errors.New("JWT-Inhalt unlesbar")
	}
	now := float64(v.Now().Unix())
	switch {
	case claims.Iss != Issuer(team):
		return fmt.Errorf("falscher Aussteller %q", claims.Iss)
	case !audContains(claims.Aud, aud):
		return errors.New("Token gilt nicht für diese Anwendung (aud)")
	case claims.Exp == nil || *claims.Exp <= now:
		return errors.New("Token abgelaufen")
	case claims.Nbf != nil && *claims.Nbf > now+30:
		return errors.New("Token noch nicht gültig")
	}
	return nil
}

func audContains(raw json.RawMessage, aud string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == aud
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == aud {
				return true
			}
		}
	}
	return false
}

// key returns the team's key for kid, fetching when unknown (at most once
// a minute) or older than an hour – keys rotate every six weeks.
func (v *Verifier) key(ctx context.Context, team, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	tk := v.keys[team]
	v.mu.Unlock()
	if k, ok := tk.keys[kid]; ok && v.Now().Sub(tk.fetched) < time.Hour {
		return k, nil
	}
	if v.Now().Sub(tk.fetched) < time.Minute {
		if k, ok := tk.keys[kid]; ok {
			return k, nil
		}
		return nil, errors.New("unbekannter Schlüssel (kid)")
	}
	keys, err := v.fetch(ctx, team)
	v.mu.Lock()
	if err == nil {
		v.keys[team] = teamKeys{keys: keys, fetched: v.Now()}
	} else {
		tk.fetched = v.Now() // do not hammer a failing endpoint
		v.keys[team] = tk
	}
	v.mu.Unlock()
	if err != nil {
		if k, ok := tk.keys[kid]; ok {
			return k, nil
		}
		return nil, fmt.Errorf("Schlüssel von Cloudflare nicht abrufbar: %w", err)
	}
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unbekannter Schlüssel (kid)")
}

func (v *Verifier) fetch(ctx context.Context, team string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.CertsURL(team), nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(out) == 0 {
		return nil, errors.New("keine RSA-Schlüssel")
	}
	return out, nil
}
