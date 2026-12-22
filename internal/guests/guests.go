// Package guests holds temporary access to single sites (H6): links the
// operator hands out and the addresses that opened them. Only the hash of a
// link's token is stored.
package guests

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Link can be opened until ValidUntil; opening it admits the visitor's
// address for Hours.
type Link struct {
	ID         string    `json:"id"`
	Site       string    `json:"site"`
	Note       string    `json:"note,omitempty"`
	Hash       string    `json:"hash"`
	Hours      int       `json:"hours"`
	Once       bool      `json:"once"`
	Uses       int       `json:"uses"`
	Created    time.Time `json:"created"`
	ValidUntil time.Time `json:"validUntil"`
}

// Grant is one admitted address (IPv6: its /64). Ended ones stay as log.
type Grant struct {
	ID    string    `json:"id"`
	Link  string    `json:"link"`
	Site  string    `json:"site"`
	Note  string    `json:"note,omitempty"`
	Net   string    `json:"net"`
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// Revoked is set when it was ended by hand.
	Revoked bool `json:"revoked,omitempty"`
}

func (g Grant) active(now time.Time) bool { return !g.Revoked && now.Before(g.Until) }

func (l Link) open(now time.Time) bool {
	return now.Before(l.ValidUntil) && !(l.Once && l.Uses > 0)
}

const (
	maxLinks  = 200
	maxGrants = 1000
	keepLog   = 30 * 24 * time.Hour
)

var (
	// ErrInvalid covers unknown, used and expired links alike.
	ErrInvalid = errors.New("Link ungültig oder abgelaufen")
	ErrFull    = errors.New("Zu viele offene Gast-Zugänge")
)

// Store is the file with links and grants.
type Store struct {
	mu     sync.Mutex
	path   string
	Links  []Link  `json:"links"`
	Grants []Grant `json:"grants"`
	now    func() time.Time
	// applied is what the site files last contained (see Changed).
	applied string
}

// Open loads path; a missing file is an empty store.
func Open(path string) *Store {
	s := &Store{path: path, now: time.Now}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, s)
	}
	return s
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// save writes the file; the caller holds the lock.
func (s *Store) save() error {
	now := s.now()
	s.Links = slices.DeleteFunc(s.Links, func(l Link) bool { return !l.open(now) && now.Sub(l.ValidUntil) > keepLog })
	s.Grants = slices.DeleteFunc(s.Grants, func(g Grant) bool { return !g.active(now) && now.Sub(g.Until) > keepLog })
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

// Create adds a link and returns its token, which is not stored.
func (s *Store) Create(site, note string, hours int, once bool, valid time.Duration) (Link, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Links) >= maxLinks {
		return Link{}, "", ErrFull
	}
	token := base64.RawURLEncoding.EncodeToString(random(32))
	now := s.now().UTC()
	l := Link{ID: hex.EncodeToString(random(6)), Site: site, Note: note, Hash: hash(token), Hours: hours, Once: once, Created: now, ValidUntil: now.Add(valid)}
	s.Links = append(s.Links, l)
	return l, token, s.save()
}

// find returns the open link of site for token.
func (s *Store) find(site, token string) *Link {
	h := []byte(hash(token))
	for i := range s.Links {
		l := &s.Links[i]
		if subtle.ConstantTimeCompare(h, []byte(l.Hash)) == 1 && l.Site == site && l.open(s.now()) {
			return l
		}
	}
	return nil
}

// Lookup reports what opening the link would give, without using it: chat
// apps open links for a preview.
func (s *Store) Lookup(site, token string) (Link, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.find(site, token); l != nil {
		return *l, nil
	}
	return Link{}, ErrInvalid
}

// Network is what gets admitted for an address: IPv4 alone, IPv6 the /64,
// since devices change the rest of it by themselves.
func Network(ip string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is6() {
		bits = 64
	}
	return a.Prefix(bits)
}

// Redeem uses the link for an address.
func (s *Store) Redeem(site, token, ip string) (Grant, error) {
	n, err := Network(ip)
	if err != nil {
		return Grant{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.find(site, token)
	if l == nil {
		return Grant{}, ErrInvalid
	}
	now := s.now().UTC()
	for _, g := range s.Grants {
		if g.Link == l.ID && g.Net == n.String() && g.active(now) {
			return g, nil // opened twice: no longer, no second use
		}
	}
	if len(s.Grants) >= maxGrants {
		return Grant{}, ErrFull
	}
	g := Grant{ID: hex.EncodeToString(random(6)), Link: l.ID, Site: site, Note: l.Note, Net: n.String(), Since: now, Until: now.Add(time.Duration(l.Hours) * time.Hour)}
	l.Uses++
	s.Grants = append(s.Grants, g)
	return g, s.save()
}

// Revoke ends a link with everyone it admitted, or a single grant.
func (s *Store) Revoke(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	found := false
	s.Links = slices.DeleteFunc(s.Links, func(l Link) bool {
		found = found || l.ID == id
		return l.ID == id
	})
	for i := range s.Grants {
		g := &s.Grants[i]
		if g.ID == id || g.Link == id {
			found = true
			if g.active(now) {
				g.Revoked, g.Until = true, now
			}
		}
	}
	if !found {
		return false, nil
	}
	return true, s.save()
}

// List returns links (without hash), and grants newest first.
func (s *Store) List() ([]Link, []Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	links, grants := slices.Clone(s.Links), slices.Clone(s.Grants)
	for i := range links {
		links[i].Hash = ""
	}
	slices.Reverse(links)
	slices.Reverse(grants)
	return links, grants
}

// Access is what the site files need to know.
type Access struct {
	// Nets are the admitted networks by site; Links the sites with a link
	// that can still be opened.
	Nets  map[string][]string
	Links map[string]bool
}

// Current is the access right now.
func (s *Store) Current() Access {
	if s == nil {
		return Access{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current()
}

func (s *Store) current() Access {
	now := s.now()
	out := Access{Nets: map[string][]string{}, Links: map[string]bool{}}
	for _, l := range s.Links {
		if l.open(now) {
			out.Links[l.Site] = true
		}
	}
	for _, g := range s.Grants {
		if g.active(now) && !slices.Contains(out.Nets[g.Site], g.Net) {
			out.Nets[g.Site] = append(out.Nets[g.Site], g.Net)
		}
	}
	for _, n := range out.Nets {
		slices.Sort(n)
	}
	return out
}

// Changed reports whether Current differs from the last call, e.g. because
// a grant ran out.
func (s *Store) Changed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _ := json.Marshal(s.current())
	changed := string(data) != s.applied
	s.applied = string(data)
	return changed
}
