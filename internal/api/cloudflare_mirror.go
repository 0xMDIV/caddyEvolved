package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/events"
	"caddyevolved/internal/ipspec"
	"slices"
)

// Mirror blocked addresses into a Cloudflare IP list (D18), so they are
// stopped at Cloudflare's edge already – with a WAF rule the operator adds
// there ("ip.src in $list" → Block). Order of priority: auto-bans, the
// manual block list, then the active block lists, up to Max entries
// (Cloudflare Free: 10 000 across all lists).

type cfMirror struct {
	Enabled   bool   `json:"enabled"`
	AccountID string `json:"accountId,omitempty"`
	ListName  string `json:"listName,omitempty"`
	Max       int    `json:"max,omitempty"`
	// Status (written by the sync).
	LastSync  time.Time `json:"lastSync,omitzero"`
	LastCount int       `json:"lastCount,omitempty"`
	LastError string    `json:"lastError,omitempty"`
	Hash      string    `json:"hash,omitempty"`
}

var reCFListName = regexp.MustCompile(`^[a-z0-9_]{1,50}$`)

func (s *Server) cfMirrorFile() string { return filepath.Join(s.Paths.Etc, "cloudflare-mirror.json") }

func (s *Server) loadCFMirror() cfMirror {
	var m cfMirror
	if data, err := os.ReadFile(s.cfMirrorFile()); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	if m.ListName == "" {
		m.ListName = "caddyevolved_blocked"
	}
	if m.Max == 0 {
		m.Max = 10000
	}
	return m
}

func (s *Server) saveCFMirror(m cfMirror) error {
	return writeFileAtomic(s.cfMirrorFile(), m)
}

// cfMirrorEntries collects what to mirror, in priority order, each once,
// in the forms Cloudflare takes (IPv4 /8–/32, IPv6 /12–/128), never a
// never-ban address.
func (s *Server) cfMirrorEntries(max int) []string {
	g := s.loadGlobal()
	var src []string
	if s.Bans != nil {
		src = append(src, s.Bans.Active()...)
	}
	if g.Firewall.Enabled {
		src = append(src, g.Firewall.Block...)
		loaded := blocklists.Load(s.listDir(), s.firewallListIDs(g.Firewall))
		for _, id := range g.Firewall.Lists {
			src = append(src, loaded[id]...)
		}
	}
	allowed := ipspec.Prefixes(g.Firewall.Allow, s.NeverBan.Env())
	seen := map[string]bool{}
	var out []string
	for _, e := range src {
		if len(out) >= max {
			break
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			a, aerr := netip.ParseAddr(e)
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 12) || p.Addr().IsPrivate() || p.Addr().IsLoopback() {
			continue
		}
		v := p.String()
		if p.IsSingleIP() {
			v = p.Addr().String()
		}
		if seen[v] {
			continue
		}
		// Cloudflare knows no exceptions: a network that holds a protected or
		// allowed address stays local, where the exception wins.
		if _, hit := s.NeverBan.Check(p.String()); hit || slices.ContainsFunc(allowed, p.Overlaps) {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// syncCFMirror pushes the entries when they changed (force: always).
func (s *Server) syncCFMirror(ctx context.Context, force bool) (cfMirror, error) {
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	m := s.loadCFMirror()
	if !m.Enabled {
		return m, errors.New("Spiegeln ist aus")
	}
	c, source := s.cloudflareConfig()
	if source == "" {
		return m, errors.New("kein Cloudflare-API-Token eingerichtet")
	}
	entries := s.cfMirrorEntries(m.Max)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	hash := hex.EncodeToString(sum[:8])
	if !force && hash == m.Hash && m.LastError == "" {
		return m, nil
	}
	err := func() error {
		cl := s.cloudflareClient(c)
		acct := m.AccountID
		if acct == "" {
			accts, err := cl.Accounts(ctx)
			if err != nil {
				return err
			}
			if len(accts) != 1 {
				return errors.New("Token sieht mehrere oder keine Konten – Konto-ID angeben")
			}
			acct = accts[0].ID
		}
		l, err := cl.EnsureIPList(ctx, acct, m.ListName)
		if err != nil {
			return err
		}
		return cl.ReplaceIPListItems(ctx, acct, l.ID, entries)
	}()
	m.LastSync = time.Now().UTC()
	if err != nil {
		m.LastError = errText(err) + " (Token braucht „Account Filter Lists: Edit“)"
	} else {
		m.LastError, m.LastCount, m.Hash = "", len(entries), hash
	}
	if saveErr := s.saveCFMirror(m); saveErr != nil {
		return m, saveErr
	}
	s.Events.Record(events.Event{Kind: events.KindBackground, Step: "cloudflare-mirror", OK: err == nil,
		Summary: "Sperren zu Cloudflare gespiegelt", Error: m.LastError, Meta: map[string]any{"entries": len(entries)}})
	if err != nil {
		return m, errors.New(m.LastError)
	}
	return m, nil
}

func (s *Server) handleCFMirrorGet(w http.ResponseWriter, r *http.Request) {
	m := s.loadCFMirror()
	writeJSON(w, http.StatusOK, map[string]any{"mirror": m, "pending": len(s.cfMirrorEntries(m.Max))})
}

func (s *Server) handleCFMirrorSave(w http.ResponseWriter, r *http.Request) {
	var in cfMirror
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	m := s.loadCFMirror()
	m.Enabled, m.AccountID = in.Enabled, strings.TrimSpace(in.AccountID)
	if in.ListName != "" {
		m.ListName = in.ListName
	}
	if in.Max != 0 {
		m.Max = in.Max
	}
	switch {
	case !reCFListName.MatchString(m.ListName):
		writeErr(w, http.StatusBadRequest, "invalid", "Listenname: a–z, 0–9 und _, bis 50 Zeichen")
		return
	case m.Max < 1 || m.Max > 500000:
		writeErr(w, http.StatusBadRequest, "invalid", "Höchstzahl 1 bis 500000 (Free-Tarif: 10000)")
		return
	case m.AccountID != "" && !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(m.AccountID):
		writeErr(w, http.StatusBadRequest, "invalid", "Konto-ID: 32 Hex-Zeichen (Cloudflare → Konto-Startseite)")
		return
	}
	m.Hash = "" // next sync pushes
	if err := s.saveCFMirror(m); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mirror": m})
}

func (s *Server) handleCFMirrorSync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	m, err := s.syncCFMirror(ctx, true)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "cf_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mirror": m})
}
