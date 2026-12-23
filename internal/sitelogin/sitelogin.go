// Package sitelogin is the login page for the users of an access list:
// password plus a code from an authenticator app. Basic auth cannot ask for
// a code, so caddy asks caddyEvolved about every request instead
// (forward_auth) and visitors log in on a page of their own.
package sitelogin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"caddyevolved/internal/auth"
)

const (
	// SessionTTL is how long a visitor stays logged in.
	SessionTTL   = 7 * 24 * time.Hour
	challengeTTL = 10 * time.Minute
	freeTries    = 5
	maxOpen      = 1000 // challenges and counted addresses kept in memory
	maxSessions  = 5000
)

var (
	ErrWrong   = errors.New("Name oder Passwort falsch")
	ErrCode    = errors.New("Code falsch")
	ErrLocked  = errors.New("zu viele Fehlversuche – bitte später erneut versuchen")
	ErrExpired = errors.New("Anmeldung abgelaufen")
)

// User is one login of an access list with its bcrypt hash.
type User struct{ Name, Hash string }

type factor struct {
	Secret   string `json:"secret"`
	LastStep int64  `json:"lastStep"` // refuses a code twice
}

type session struct {
	Site  string    `json:"site"`
	List  string    `json:"list"`
	User  string    `json:"user"`
	Hash  string    `json:"hash"` // of the password hash: a new password ends the session
	Until time.Time `json:"until"`
}

// Challenge is a login whose password was right. Enroll means the user has no
// app yet and has to confirm the first code of Secret.
type Challenge struct {
	Token, User, Secret, URI string
	Enroll                   bool

	site, list, hash string
	until            time.Time
}

type failure struct {
	count       int
	last, until time.Time
}

// Store is the file with the secrets and sessions. Sessions are stored under
// the hash of their token.
type Store struct {
	mu   sync.Mutex
	path string
	// Key proves that a question comes from caddy's configuration and not
	// from a visitor of the published WebUI.
	Key      string             `json:"key"`
	Factors  map[string]factor  `json:"factors"`
	Sessions map[string]session `json:"sessions"`

	open  map[string]Challenge
	fails map[string]failure
	slots chan struct{} // bcrypt is expensive, a flood must not take the CPU
	now   func() time.Time
}

// Open loads path. A damaged file is an error: starting empty would let
// anybody with the password set up a new app.
func Open(path string) (*Store, error) {
	s := &Store{path: path, open: map[string]Challenge{}, fails: map[string]failure{}, slots: make(chan struct{}, 2), now: time.Now}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, s)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.Factors == nil {
		s.Factors = map[string]factor{}
	}
	if s.Sessions == nil {
		s.Sessions = map[string]session{}
	}
	if s.Key == "" {
		s.Key = random()
		return s, s.save()
	}
	return s, nil
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

func id(list, user string) string { return list + "/" + user }

func (s *Store) save() error {
	now := s.now()
	maps.DeleteFunc(s.Sessions, func(_ string, x session) bool { return !now.Before(x.Until) })
	data, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

// ValidKey checks the key caddy sends along.
func (s *Store) ValidKey(key string) bool {
	return subtle.ConstantTimeCompare([]byte(key), []byte(s.Key)) == 1
}

// Session returns the user logged in with token at site.
func (s *Store) Session(token, site, list string, users []User) (string, bool) {
	if token == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.Sessions[digest(token)]
	if !ok || x.Site != site || x.List != list || !s.now().Before(x.Until) {
		return "", false
	}
	if _, enrolled := s.Factors[id(list, x.User)]; !enrolled {
		return "", false
	}
	return x.User, slices.ContainsFunc(users, func(u User) bool { return u.Name == x.User && digest(u.Hash) == x.Hash })
}

// take counts a try for key before it is checked, so parallel guesses do not
// get more of them. Success clears the count.
func (s *Store) take(key string) error {
	now := s.now()
	if len(s.fails) >= maxOpen {
		maps.DeleteFunc(s.fails, func(_ string, f failure) bool { return now.Sub(f.last) > time.Hour && !now.Before(f.until) })
	}
	f := s.fails[key]
	if now.Before(f.until) {
		return ErrLocked
	}
	if now.Sub(f.last) > 24*time.Hour {
		f.count = 0
	}
	f.count++
	f.last = now
	if f.count >= freeTries {
		wait := time.Minute
		for i := freeTries; i < f.count && wait < 6*time.Hour; i++ {
			wait *= 5
		}
		f.until = now.Add(min(wait, 6*time.Hour))
	}
	s.fails[key] = f
	return nil
}

// network is what one visitor can change at will: the address, or its /64.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// a hash nobody knows the password of, so unknown names take as long
var dummy = sync.OnceValue(func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte(random()), 14)
	return h
})

// Password checks the first step and opens a challenge for the code.
func (s *Store) Password(site, list, name, password, ip string, users []User) (Challenge, error) {
	key := "ip " + network(ip)
	s.mu.Lock()
	err := s.take(key)
	s.mu.Unlock()
	if err != nil {
		return Challenge{}, err
	}
	var hash []byte
	for _, u := range users {
		if u.Name == name {
			hash = []byte(u.Hash)
		}
	}
	known := hash != nil
	if !known {
		hash = dummy()
	}
	s.slots <- struct{}{}
	err = bcrypt.CompareHashAndPassword(hash, []byte(password))
	<-s.slots
	if err != nil || !known {
		return Challenge{}, ErrWrong
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fails, key)
	now := s.now()
	c := Challenge{Token: random(), User: name, site: site, list: list, hash: digest(string(hash)), until: now.Add(challengeTTL)}
	if _, ok := s.Factors[id(list, name)]; !ok {
		c.Enroll = true
		if c.Secret, c.URI, err = auth.NewTOTP(site, name); err != nil {
			return Challenge{}, err
		}
	}
	maps.DeleteFunc(s.open, func(_ string, x Challenge) bool { return !now.Before(x.until) })
	if len(s.open) >= maxOpen {
		return Challenge{}, ErrLocked
	}
	s.open[c.Token] = c
	return c, nil
}

// Code checks the second step and returns the token of the new session. On a
// wrong code the challenge comes back, to ask again.
func (s *Store) Code(token, site, list, code string) (string, Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c, ok := s.open[token]
	if !ok || c.site != site || c.list != list || !now.Before(c.until) {
		return "", Challenge{}, ErrExpired
	}
	who := id(list, c.User)
	f, enrolled := s.Factors[who]
	if enrolled == c.Enroll {
		// Set up or reset in the meantime.
		delete(s.open, token)
		return "", Challenge{}, ErrExpired
	}
	if c.Enroll {
		f = factor{Secret: c.Secret}
	}
	// Per user: whoever gets here knows the password already.
	if err := s.take("code " + who); err != nil {
		return "", c, err
	}
	step, ok := auth.VerifyTOTP(f.Secret, strings.ReplaceAll(strings.TrimSpace(code), " ", ""), now, f.LastStep)
	if !ok {
		return "", c, ErrCode
	}
	if len(s.Sessions) >= maxSessions {
		return "", c, ErrLocked
	}
	delete(s.fails, "code "+who)
	delete(s.open, token)
	f.LastStep = step
	s.Factors[who] = f
	out := random()
	s.Sessions[digest(out)] = session{Site: site, List: list, User: c.User, Hash: c.hash, Until: now.Add(SessionTTL).UTC()}
	return out, c, s.save()
}

// Logout ends one session.
func (s *Store) Logout(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Sessions, digest(token))
	return s.save()
}

// Enrolled reports whether the user has set up an app.
func (s *Store) Enrolled(list, user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.Factors[id(list, user)]
	return ok
}

// Reset forgets the app of a user and ends their sessions; the next login
// sets up a new one. It reports whether there was one.
func (s *Store) Reset(list, user string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.Factors[id(list, user)]
	if !ok {
		return false, nil
	}
	s.drop(list, user)
	return true, s.save()
}

func (s *Store) drop(list, user string) {
	delete(s.Factors, id(list, user))
	delete(s.fails, "code "+id(list, user))
	maps.DeleteFunc(s.Sessions, func(_ string, x session) bool { return x.List == list && x.User == user })
}

// Keep forgets every user of list that is not in names, so a later user of
// the same name does not inherit the app.
func (s *Store) Keep(list string, names []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for k := range s.Factors {
		if l, user, _ := strings.Cut(k, "/"); l == list && !slices.Contains(names, user) {
			s.drop(list, user)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.save()
}
