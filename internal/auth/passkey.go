package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkeys (WebAuthn): the browser, a password manager like Bitwarden or
// Vaultwarden, or a security key proves a key instead of password and code.
// The device has to be unlocked for it (user verification), so a passkey is
// two factors in one. Password and code keep working beside it.

// Passkey is one registered key. It is bound to the host name it was created
// on; browsers offer it nowhere else.
type Passkey struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Host     string              `json:"host"`
	Created  time.Time           `json:"created"`
	LastUsed time.Time           `json:"lastUsed,omitzero"`
	Cred     webauthn.Credential `json:"cred"`
}

const (
	maxPasskeys       = 20
	maxPasskeyPending = 256
	passkeyTTL        = 5 * time.Minute
)

var (
	ErrPasskeyHost = errors.New("Passkeys brauchen einen Hostnamen: Browser erlauben sie nicht auf einer IP-Adresse")
	ErrNoPasskey   = errors.New("Für diese Adresse ist kein Passkey eingerichtet")
	ErrPasskey     = errors.New("Passkey nicht angenommen")
	ErrPasskeyMany = fmt.Errorf("Höchstens %d Passkeys", maxPasskeys)
)

// passkeyCeremony is a request a browser is answering right now.
type passkeyCeremony struct {
	host    string // host[:port] the browser is on
	login   bool
	started time.Time
	data    webauthn.SessionData
}

// passkeyUser is the one user of caddyEvolved.
type passkeyUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u passkeyUser) WebAuthnName() string                       { return "admin" }
func (u passkeyUser) WebAuthnDisplayName() string                { return "caddyEvolved" }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// PasskeyHost is the name passkeys are bound to for a request to host[:port].
func PasskeyHost(host string) (string, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || net.ParseIP(host) != nil {
		return "", ErrPasskeyHost
	}
	return host, nil
}

func relyingParty(host string) (*webauthn.WebAuthn, string, error) {
	rp, err := PasskeyHost(host)
	if err != nil {
		return nil, "", err
	}
	origins := []string{"https://" + host}
	if rp == "localhost" {
		origins = append(origins, "http://"+host) // the only name browsers trust without TLS
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID: rp, RPDisplayName: "caddyEvolved", RPOrigins: origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: new(true), UserVerification: protocol.VerificationRequired,
		},
		// Password managers add outputs nobody asked for; they are not used.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	return w, rp, err
}

func (s *Store) passkeyUserLocked(rp string) passkeyUser {
	u := passkeyUser{id: s.PasskeyUser}
	for _, p := range s.Passkeys {
		if p.Host == rp {
			u.creds = append(u.creds, p.Cred)
		}
	}
	return u
}

func (s *Store) startCeremonyLocked(c passkeyCeremony) string {
	if s.ceremonies == nil {
		s.ceremonies = map[string]passkeyCeremony{}
	}
	oldest := ""
	for id, x := range s.ceremonies {
		if time.Since(x.started) > passkeyTTL {
			delete(s.ceremonies, id)
		} else if oldest == "" || x.started.Before(s.ceremonies[oldest].started) {
			oldest = id
		}
	}
	if len(s.ceremonies) >= maxPasskeyPending {
		delete(s.ceremonies, oldest)
	}
	id := rand.Text()
	c.started = time.Now()
	s.ceremonies[id] = c
	return id
}

// takeCeremonyLocked hands a request out once.
func (s *Store) takeCeremonyLocked(id string, login bool) (passkeyCeremony, error) {
	c, ok := s.ceremonies[id]
	delete(s.ceremonies, id)
	if !ok || c.login != login || time.Since(c.started) > passkeyTTL {
		return c, fmt.Errorf("%w: Anfrage abgelaufen, bitte noch einmal versuchen", ErrPasskey)
	}
	return c, nil
}

// passkeyError keeps the reason: the library puts it in DevInfo.
func passkeyError(err error) error {
	var e *protocol.Error
	if errors.As(err, &e) && e.DevInfo != "" {
		return fmt.Errorf("%w (%s: %s)", ErrPasskey, e.Details, e.DevInfo)
	}
	return fmt.Errorf("%w (%s)", ErrPasskey, err)
}

// BeginPasskey starts the registration for the host the browser is on. The
// caller has checked password and code (Reauth).
func (s *Store) BeginPasskey(host string) (string, any, error) {
	w, rp, err := relyingParty(host)
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Passkeys) >= maxPasskeys {
		return "", nil, ErrPasskeyMany
	}
	if len(s.PasskeyUser) == 0 {
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return "", nil, err
		}
		s.PasskeyUser = id
		if err := s.saveLocked(); err != nil {
			return "", nil, err
		}
	}
	u := s.passkeyUserLocked(rp)
	var known []protocol.CredentialDescriptor
	for _, c := range u.creds {
		known = append(known, c.Descriptor())
	}
	opts, data, err := w.BeginRegistration(u, webauthn.WithExclusions(known))
	if err != nil {
		return "", nil, passkeyError(err)
	}
	return s.startCeremonyLocked(passkeyCeremony{host: host, data: *data}), opts, nil
}

// FinishPasskey stores the key from the browser's answer.
func (s *Store) FinishPasskey(id, name string, answer []byte) (Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.takeCeremonyLocked(id, false)
	if err != nil {
		return Passkey{}, err
	}
	w, rp, err := relyingParty(c.host)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return Passkey{}, passkeyError(err)
	}
	cred, err := w.CreateCredential(s.passkeyUserLocked(rp), c.data, parsed)
	if err != nil {
		return Passkey{}, passkeyError(err)
	}
	if slices.ContainsFunc(s.Passkeys, func(p Passkey) bool { return bytes.Equal(p.Cred.ID, cred.ID) }) {
		return Passkey{}, fmt.Errorf("%w: schon eingerichtet", ErrPasskey)
	}
	if name = strings.TrimSpace(name); name == "" {
		name = "Passkey"
	}
	if r := []rune(name); len(r) > 60 {
		name = string(r[:60])
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return Passkey{}, err
	}
	p := Passkey{ID: hex.EncodeToString(b), Name: name, Host: rp, Created: time.Now().UTC(), Cred: *cred}
	s.Passkeys = append(s.Passkeys, p)
	return p, s.saveLocked()
}

// BeginPasskeyLogin starts a login without a user name: the device offers
// the keys it has for this host.
func (s *Store) BeginPasskeyLogin(host string) (string, any, error) {
	w, rp, err := relyingParty(host)
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.passkeyUserLocked(rp).creds) == 0 {
		return "", nil, ErrNoPasskey
	}
	opts, data, err := w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, passkeyError(err)
	}
	return s.startCeremonyLocked(passkeyCeremony{host: host, login: true, data: *data}), opts, nil
}

// FinishPasskeyLogin checks the answer and issues a session. There is
// nothing to guess here, so failures do not lock the address out.
func (s *Store) FinishPasskeyLogin(id string, answer []byte, userAgent, remote string, ttl time.Duration) (Session, Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.takeCeremonyLocked(id, true)
	if err != nil {
		return Session{}, Passkey{}, err
	}
	w, rp, err := relyingParty(c.host)
	if err != nil {
		return Session{}, Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return Session{}, Passkey{}, passkeyError(err)
	}
	user := s.passkeyUserLocked(rp)
	_, cred, err := w.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if len(user.id) == 0 || !bytes.Equal(handle, user.id) {
			return nil, ErrNoPasskey
		}
		return user, nil
	}, c.data, parsed)
	if err != nil {
		return Session{}, Passkey{}, passkeyError(err)
	}
	i := slices.IndexFunc(s.Passkeys, func(p Passkey) bool { return p.Host == rp && bytes.Equal(p.Cred.ID, cred.ID) })
	if i < 0 {
		return Session{}, Passkey{}, ErrPasskey
	}
	if cred.Authenticator.CloneWarning {
		return Session{}, Passkey{}, fmt.Errorf("%w: der Zähler des Geräts läuft rückwärts, der Schlüssel wurde möglicherweise kopiert", ErrPasskey)
	}
	s.Passkeys[i].Cred, s.Passkeys[i].LastUsed = *cred, time.Now().UTC()
	sess, err := s.issueLocked(userAgent, remote, ttl)
	return sess, s.Passkeys[i], err
}

// ListPasskeys returns the registered keys, oldest first.
func (s *Store) ListPasskeys() []Passkey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Passkeys)
}

// HasPasskey reports whether a key exists for the host[:port].
func (s *Store) HasPasskey(host string) bool {
	rp, err := PasskeyHost(host)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.Passkeys, func(p Passkey) bool { return p.Host == rp })
}

// RemovePasskey deletes one key.
func (s *Store) RemovePasskey(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.Passkeys)
	s.Passkeys = slices.DeleteFunc(s.Passkeys, func(p Passkey) bool { return p.ID == id })
	return len(s.Passkeys) < n && s.saveLocked() == nil
}
