package api

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"caddyevolved/i18n"
	"caddyevolved/internal/events"
	"caddyevolved/internal/guests"
	"caddyevolved/internal/sites"
)

// Guest access with an end (H6, internal/guests).

func (s *Server) guestStore() *guests.Store {
	s.guestOnce.Do(func() { s.guestFile = guests.Open(filepath.Join(s.Paths.StateDir, "guests.json")) })
	return s.guestFile
}

// syncGuests writes the site files when access began or ended.
func (s *Server) syncGuests(ctx context.Context, summary string) error {
	if !s.guestStore().Changed() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return s.resyncSites(ctx, summary)
}

func (s *Server) guestLoop(ctx context.Context) {
	s.guestStore().Changed() // the start wrote the current state
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = s.syncGuests(ctx, "Gast-Zugang: abgelaufene Zugänge entfernt")
		}
	}
}

func (s *Server) handleGuests(w http.ResponseWriter, r *http.Request) {
	links, grants := s.guestStore().List()
	writeJSON(w, http.StatusOK, map[string]any{"links": links, "grants": grants, "now": time.Now().UTC()})
}

func (s *Server) handleGuestCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Site      string `json:"site"`
		Note      string `json:"note"`
		Hours     int    `json:"hours"`
		Once      bool   `json:"once"`
		ValidDays int    `json:"validDays"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.Note = strings.TrimSpace(in.Note)
	if in.Hours < 1 || in.Hours > 720 || in.ValidDays < 1 || in.ValidDays > 30 || len([]rune(in.Note)) > 100 {
		writeErr(w, http.StatusBadRequest, "invalid", "Dauer 1–720 Stunden, Link 1–30 Tage gültig, Notiz höchstens 100 Zeichen")
		return
	}
	site, err := s.Sites.Get(in.Site)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	i := slices.IndexFunc(site.Domains, func(d string) bool { return d != "" && !strings.ContainsAny(d, "*") && !strings.HasPrefix(d, ":") })
	if !site.Enabled || !site.GuestsPossible() || i < 0 {
		writeErr(w, http.StatusUnprocessableEntity, "invalid", "Gast-Zugang braucht eine aktive Site mit einer festen Domain, keine Weiterleitung und keine eigene Konfiguration")
		return
	}
	link, token, err := s.guestStore().Create(site.ID, in.Note, in.Hours, in.Once, time.Duration(in.ValidDays)*24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusConflict, "guests", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindProxy, Step: "guest", OK: true, Summary: fmt.Sprintf("Gast-Link für %s erstellt (%d Stunden)", site.ID, in.Hours), Meta: map[string]any{"site": site.ID, "link": link.ID, "note": in.Note}})
	s.syncGuests(r.Context(), "Gast-Link für "+site.ID+" aktiv")
	scheme := "https"
	if site.TLS == sites.TLSOff {
		scheme = "http"
	}
	link.Hash = ""
	writeJSON(w, http.StatusCreated, map[string]any{"link": link, "url": scheme + "://" + site.Domains[i] + sites.GuestPath + "?token=" + token})
}

func (s *Server) handleGuestRevoke(w http.ResponseWriter, r *http.Request) {
	found, err := s.guestStore().Revoke(r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "Gast-Zugang nicht gefunden")
		return
	}
	s.Events.Record(events.Event{Kind: events.KindProxy, Step: "guest", OK: true, Summary: "Gast-Zugang widerrufen", Meta: map[string]any{"id": r.PathValue("id")}})
	if resyncFailed(w, s.syncGuests(r.Context(), "Gast-Zugang widerrufen")) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

var errGuestAddress = errors.New("Adresse des Besuchers nicht erkennbar")

// guestAddress refuses addresses that stand for more than one visitor: the
// own network and a CDN mean caddy does not see who is behind it.
func (s *Server) guestAddress(ip string) error {
	n, err := guests.Network(ip)
	if err != nil {
		return errGuestAddress
	}
	a := n.Addr()
	if !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
		return errGuestAddress
	}
	for _, ranges := range append(mapValues(s.proxyRanges(s.loadGlobal())), sites.CloudflareRanges) {
		for _, r := range ranges {
			if p, err := netip.ParsePrefix(r); err == nil && p.Overlaps(n) {
				return errGuestAddress
			}
		}
	}
	return nil
}

func mapValues(m map[string][]string) [][]string {
	var out [][]string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// handleGuestPage answers the visitor. Opening the link only shows a button,
// because chat apps fetch links for a preview.
func (s *Server) handleGuestPage(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip == nil || !(ip.IsLoopback() || host == s.Bind) || r.Header.Get("X-Cev-Guest-Ip") == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	lang := i18n.Default.Match(r.Header.Get("Accept-Language"))
	t := func(key string, p map[string]any) string { return html.EscapeString(i18n.T(lang, "guestPage."+key, p)) }
	site, token, ip := r.URL.Query().Get("site"), r.URL.Query().Get("token"), r.Header.Get("X-Cev-Guest-Ip")
	h := w.Header()
	h.Del("Strict-Transport-Security") // the site decides that
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	page := func(status int, title, body, head string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "<!doctype html><html lang=%s><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=robots content=noindex>%s<title>%s</title><style>%s button{font:inherit;padding:.6rem 1.2rem;border:0;border-radius:.5rem;background:#1f6feb;color:#fff;cursor:pointer;margin-top:1rem}</style><main><h1>%s</h1>%s</main></html>",
			lang, head, title, sites.PageCSS, title, body)
	}
	link, err := s.guestStore().Lookup(site, token)
	if err != nil {
		page(http.StatusNotFound, t("invalidTitle", nil), "<p>"+t("invalid", nil)+"</p>", "")
		return
	}
	if r.Method != http.MethodPost {
		page(http.StatusOK, t("title", nil), "<p>"+t("text", map[string]any{"count": link.Hours})+"</p><form method=post action='?token="+url.QueryEscape(token)+"'><button>"+t("button", nil)+"</button></form>", "")
		return
	}
	if err := s.guestAddress(ip); err != nil {
		s.Events.Record(events.Event{Kind: events.KindProxy, Step: "guest", Summary: "Gast-Link für " + site + " nicht eingelöst: " + ip, Error: "Caddy sieht nicht die Adresse des Besuchers – „Echte Besucher-IPs“ prüfen"})
		page(http.StatusConflict, t("invalidTitle", nil), "<p>"+t("address", nil)+"</p>", "")
		return
	}
	grant, err := s.guestStore().Redeem(site, token, ip)
	if err != nil {
		page(http.StatusNotFound, t("invalidTitle", nil), "<p>"+t("invalid", nil)+"</p>", "")
		return
	}
	s.Events.Record(events.Event{Kind: events.KindProxy, Step: "guest", OK: true, Summary: fmt.Sprintf("Gast-Zugang zu %s für %s bis %s", site, grant.Net, grant.Until.Local().Format("02.01. 15:04")), Meta: map[string]any{"site": site, "link": link.ID, "note": link.Note}})
	// Caddy reloads while it still carries this answer, so do not wait.
	go s.syncGuests(context.WithoutCancel(r.Context()), "Gast-Zugang zu "+site+" für "+grant.Net)
	page(http.StatusOK, t("doneTitle", nil), "<p>"+t("done", nil)+"</p>", "<meta http-equiv=refresh content='5;url=/'>")
}
