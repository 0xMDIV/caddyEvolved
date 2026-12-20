package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Two-factor login (G3): TOTP after RFC 6238 (SHA-1, 6 digits, 30 s),
// which every authenticator app speaks, plus one-time recovery codes.

// TOTP is the second factor of the login.
type TOTP struct {
	Secret   string           `json:"secret"` // base32, no padding
	Enabled  bool             `json:"enabled"`
	Recovery []HashedPassword `json:"recovery,omitempty"`
	// LastStep refuses a code twice (replay within its 30 s).
	LastStep int64 `json:"lastStep,omitempty"`
}

var (
	ErrTOTPNeeded = errors.New("Code aus der Authenticator-App fehlt")
	ErrTOTPWrong  = errors.New("Code falsch")
	ErrNoPending  = errors.New("keine Einrichtung begonnen")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// TOTPCode is the code for secret at t (tests, CLI).
func TOTPCode(secret string, t time.Time) string {
	key, _ := b32.DecodeString(strings.ToUpper(secret))
	return totpCode(key, t.Unix()/30)
}

// verifyTOTP accepts the code of the current step ±1 and returns its step.
func verifyTOTP(secret, code string, now time.Time, last int64) (int64, bool) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil || len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, s := range []int64{step - 1, step, step + 1} {
		if s <= last {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpCode(key, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// TOTPEnabled reports whether the login asks for a code.
func (s *Store) TOTPEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.TwoFactor != nil && s.TwoFactor.Enabled
}

// BeginTOTP creates a new secret (not active until ConfirmTOTP) and returns
// it with the otpauth:// URI for the app.
func (s *Store) BeginTOTP(issuer, account string) (secret, uri string, err error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = b32.EncodeToString(raw)
	s.mu.Lock()
	s.PendingTOTP = secret
	err = s.saveLocked()
	s.mu.Unlock()
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	uri = "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
	return secret, uri, err
}

// ConfirmTOTP activates the pending secret when code matches and returns
// ten one-time recovery codes (shown once).
func (s *Store) ConfirmTOTP(code string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.PendingTOTP == "" {
		return nil, ErrNoPending
	}
	step, ok := verifyTOTP(s.PendingTOTP, strings.TrimSpace(code), time.Now(), 0)
	if !ok {
		return nil, ErrTOTPWrong
	}
	codes := make([]string, 10)
	hashes := make([]HashedPassword, 10)
	for i := range codes {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c := strings.ToLower(b32.EncodeToString(b)) // 16 characters
		codes[i] = c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
		h, err := HashPassword(codes[i])
		if err != nil {
			return nil, err
		}
		hashes[i] = h
	}
	s.TwoFactor = &TOTP{Secret: s.PendingTOTP, Enabled: true, Recovery: hashes, LastStep: step}
	s.PendingTOTP = ""
	return codes, s.saveLocked()
}

// DisableTOTP turns the second factor off.
func (s *Store) DisableTOTP() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TwoFactor, s.PendingTOTP = nil, ""
	return s.saveLocked()
}

// checkSecondLocked verifies a TOTP or recovery code; the caller holds mu.
func (s *Store) checkSecondLocked(code string, now time.Time) error {
	t := s.TwoFactor
	if t == nil || !t.Enabled {
		return nil
	}
	code = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), " ", ""))
	if code == "" {
		return ErrTOTPNeeded
	}
	if step, ok := verifyTOTP(t.Secret, code, now, t.LastStep); ok {
		t.LastStep = step
		return nil
	}
	for i, h := range t.Recovery {
		if h.Verify(code) {
			t.Recovery = append(t.Recovery[:i:i], t.Recovery[i+1:]...)
			return nil
		}
	}
	return ErrTOTPWrong
}

// CheckSecond verifies a code outside the login (disabling 2FA).
func (s *Store) CheckSecond(code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.checkSecondLocked(code, time.Now())
	if err == nil {
		s.saveLocked()
	}
	return err
}

// RecoveryLeft counts the unused recovery codes.
func (s *Store) RecoveryLeft() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.TwoFactor == nil {
		return 0
	}
	return len(s.TwoFactor.Recovery)
}
