// Package webpush sends messages to browsers (J5): the content is encrypted
// for the device (RFC 8291, aes128gcm), the server identifies itself with
// its own key (VAPID, RFC 8292). The push service only sees who and when.
package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxPayload is what every push service accepts.
const MaxPayload = 3000

// ErrGone: the device withdrew its permission, forget the subscription.
var ErrGone = errors.New("Gerät hat sich abgemeldet")

// Subscription is what the browser's PushManager returns.
type Subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
}

func unb64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s Subscription) keys() (*ecdh.PublicKey, []byte, error) {
	raw, err := unb64(s.Keys.P256dh)
	if err != nil {
		return nil, nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, nil, err
	}
	auth, err := unb64(s.Keys.Auth)
	if err == nil && len(auth) != 16 {
		err = errors.New("auth: 16 Bytes erwartet")
	}
	return pub, auth, err
}

func (s Subscription) Validate() error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(s.Endpoint) > 2000 {
		return errors.New("Push-Adresse ungültig")
	}
	if _, _, err := s.keys(); err != nil {
		return fmt.Errorf("Push-Schlüssel ungültig: %w", err)
	}
	return nil
}

// NewKey creates the server's key; PublicKey is what browsers subscribe with.
func NewKey() (string, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return b64(k.Bytes()), nil
}

func PublicKey(key string) (string, error) {
	raw, err := unb64(key)
	if err != nil {
		return "", err
	}
	k, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return b64(k.PublicKey().Bytes()), nil
}

func encrypt(s Subscription, plain []byte, own *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	pub, auth, err := s.keys()
	if err != nil {
		return nil, err
	}
	shared, err := own.ECDH(pub)
	if err != nil {
		return nil, err
	}
	ownPub := own.PublicKey().Bytes()
	ikm, err := hkdf.Key(sha256.New, shared, auth, "WebPush: info\x00"+string(pub.Bytes())+string(ownPub), 32)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := bytes.NewBuffer(salt[:16:16])
	_ = binary.Write(out, binary.BigEndian, uint32(4096))
	out.WriteByte(byte(len(ownPub)))
	out.Write(ownPub)
	out.Write(gcm.Seal(nil, nonce, append(bytes.Clone(plain), 2), nil))
	return out.Bytes(), nil
}

func token(key, audience, contact string, now time.Time) (string, error) {
	raw, err := unb64(key)
	if err != nil {
		return "", err
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return "", err
	}
	claims, _ := json.Marshal(map[string]any{"aud": audience, "exp": now.Add(12 * time.Hour).Unix(), "sub": contact})
	head := b64([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64(claims)
	sum := sha256.Sum256([]byte(head))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return head + "." + b64(sig), nil
}

// Send delivers one message. contact is a URL the push service may use.
func Send(ctx context.Context, c *http.Client, s Subscription, key, contact string, payload []byte, ttl time.Duration, urgent bool) error {
	if len(payload) > MaxPayload {
		return errors.New("Push-Nachricht zu lang")
	}
	own, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	body, err := encrypt(s, payload, own, salt)
	if err != nil {
		return err
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil {
		return err
	}
	jwt, err := token(key, u.Scheme+"://"+u.Host, contact, time.Now())
	if err != nil {
		return err
	}
	pub, err := PublicKey(key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(int(ttl.Seconds())))
	if urgent {
		req.Header.Set("Urgency", "high")
	}
	req.Header.Set("Authorization", "vapid t="+jwt+", k="+pub)
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error // its text contains the device's secret address
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return ErrGone
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("Push-Dienst: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(text)))
	}
	return nil
}
