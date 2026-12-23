package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/certs"
	"caddyevolved/internal/ctlog"
	"caddyevolved/internal/events"
)

// Watch over the Certificate Transparency logs (H2): every public
// certificate for the own domains is logged; one that this caddy did not
// get is reported once. Opt-in, because crt.sh learns the domain names.

const (
	ctInterval = 6 * time.Hour
	ctRetry    = time.Hour
)

// ctConfig lives in /etc/caddyevolved/ct-watch.json.
type ctConfig struct {
	Enabled bool `json:"enabled"`
	// Domains are watched besides those of the sites.
	Domains []string `json:"domains"`
	// TrustIssuers are organizations whose certificates are fine, e.g.
	// Cloudflare's CAs for a proxied domain.
	TrustIssuers []string `json:"trustIssuers"`
}

// Certificate states.
const (
	ctOwn     = "own"     // this caddy has or had it
	ctTrusted = "trusted" // issuer on the list
	ctKnown   = "known"   // confirmed by the operator
	ctBefore  = "before"  // was there at the first check, never reported
	ctForeign = "foreign" // reported
)

type ctCert struct {
	ctlog.Cert
	Domain string    `json:"domain"`
	State  string    `json:"state"`
	Seen   time.Time `json:"seen"`
}

// ctState lives in the state directory.
type ctState struct {
	// Own are serials of certificates seen in caddy's storage.
	Own map[string]time.Time `json:"own"`
	// Checked is the last good check per domain.
	Checked map[string]time.Time `json:"checked"`
	Certs   map[string]*ctCert   `json:"certs"`
	Error   string               `json:"error,omitempty"`
	Tried   time.Time            `json:"tried,omitzero"`
}

var reDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

func (s *Server) ctFile() string      { return filepath.Join(s.Paths.Etc, "ct-watch.json") }
func (s *Server) ctStateFile() string { return filepath.Join(s.Paths.StateDir, "ct-watch.json") }

func (s *Server) loadCT() ctConfig {
	c := ctConfig{}
	if data, err := os.ReadFile(s.ctFile()); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	if c.Domains == nil {
		c.Domains = []string{}
	}
	if c.TrustIssuers == nil {
		c.TrustIssuers = []string{}
	}
	return c
}

func (s *Server) loadCTState() ctState {
	var st ctState
	if data, err := os.ReadFile(s.ctStateFile()); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	if st.Own == nil {
		st.Own = map[string]time.Time{}
	}
	if st.Checked == nil {
		st.Checked = map[string]time.Time{}
	}
	if st.Certs == nil {
		st.Certs = map[string]*ctCert{}
	}
	return st
}

func (s *Server) saveCTState(st ctState) error {
	data, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.ctStateFile()), 0o755); err != nil {
		return err
	}
	return os.WriteFile(s.ctStateFile(), data, 0o644)
}

// baseDomains are the registrable domains of all sites plus extra ones.
func (s *Server) baseDomains(extra []string) []string {
	out := []string{}
	add := func(d string) {
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	list, _ := s.Sites.List()
	for _, x := range list {
		for _, d := range x.Domains {
			add(ctlog.Base(certHost(d)))
		}
	}
	for _, d := range extra {
		add(d)
	}
	slices.Sort(out)
	return out
}

// checkCT asks the logs once for every domain.
func (s *Server) checkCT(ctx context.Context) error {
	s.ctMu.Lock()
	defer s.ctMu.Unlock()
	cfg, st, now := s.loadCT(), s.loadCTState(), time.Now().UTC()
	base := s.ctURL
	if base == "" {
		base = ctlog.DefaultURL
	}
	var errs []error
	for i, domain := range s.baseDomains(cfg.Domains) {
		if i > 0 && s.ctURL == "" {
			select { // crt.sh refuses quick repeats
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
		c, cancel := context.WithTimeout(ctx, 2*time.Minute)
		found, err := ctlog.Lookup(c, &http.Client{}, base, domain)
		cancel()
		if err != nil {
			errs = append(errs, errors.New(domain+": "+errText(err)))
			continue
		}
		// Read after the lookup: a certificate caddy got meanwhile is there.
		s.rememberOwn(&st, now)
		_, had := st.Checked[domain]
		for _, x := range found {
			old := st.Certs[x.Serial]
			_, own := st.Own[x.Serial]
			state := ctForeign
			switch {
			case own:
				state = ctOwn
			case old != nil:
				state = old.State
			case slices.Contains(cfg.TrustIssuers, ctlog.Organization(x.Issuer)):
				state = ctTrusted
			case !had:
				state = ctBefore
			}
			if old != nil {
				old.State = state
				continue
			}
			st.Certs[x.Serial] = &ctCert{Cert: x, Domain: domain, State: state, Seen: now}
			if state == ctForeign {
				names := strings.Join(x.Names[:min(len(x.Names), 5)], ", ")
				summary := "Fremdes Zertifikat für " + names
				detail := "Ausgestellt von " + ctlog.Organization(x.Issuer) + " am " + x.NotBefore.Format("02.01.2006") + ", nicht von diesem Caddy angefordert. Prüfen unter Zertifikate."
				s.Events.Record(events.Event{Kind: events.KindCert, Step: "ct-watch", Summary: summary, Error: detail, Meta: map[string]any{"serial": x.Serial, "domain": domain}})
				s.raiseAlarm(AlarmForeignCert, x.Serial, false, summary, detail)
			}
		}
		st.Checked[domain] = now
	}
	for serial, x := range st.Certs {
		if now.After(x.NotAfter) {
			delete(st.Certs, serial)
		}
	}
	err := errors.Join(errs...)
	st.Tried, st.Error = now, errText(err)
	return errors.Join(err, s.saveCTState(st))
}

// rememberOwn keeps the serials caddy replaces on renewal.
func (s *Server) rememberOwn(st *ctState, now time.Time) {
	have, _ := certs.List(s.Paths.CaddyStorage)
	for _, c := range have {
		if c.Source != "internal" {
			st.Own[ctlog.Serial(c.Serial)] = c.NotAfter
		}
	}
	for serial, end := range st.Own {
		if now.After(end) {
			delete(st.Own, serial)
		}
	}
}

func (s *Server) ctLoop(ctx context.Context) {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		if s.loadCT().Enabled {
			st := s.loadCTState()
			wait := ctInterval
			if st.Error != "" {
				wait = ctRetry
			}
			if time.Since(st.Tried) >= wait {
				_ = s.checkCT(ctx) // the error is stored for the card
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) handleCTGet(w http.ResponseWriter, r *http.Request) {
	cfg, st := s.loadCT(), s.loadCTState()
	list := []*ctCert{}
	issuers := map[string]string{}
	for _, c := range st.Certs {
		list = append(list, c)
		issuers[c.Serial] = ctlog.Organization(c.Issuer)
	}
	slices.SortFunc(list, func(a, b *ctCert) int { return b.NotBefore.Compare(a.NotBefore) })
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": cfg, "domains": s.baseDomains(cfg.Domains), "certificates": list, "issuers": issuers,
		"tried": st.Tried, "error": st.Error,
	})
}

func (s *Server) handleCTSave(w http.ResponseWriter, r *http.Request) {
	var in ctConfig
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	domains, issuers := []string{}, []string{}
	for _, d := range in.Domains {
		if d = strings.ToLower(strings.TrimSpace(d)); d == "" {
			continue
		}
		if !reDomain.MatchString(d) || len(d) > 253 {
			writeErr(w, http.StatusUnprocessableEntity, "invalid", "Keine gültige Domain: "+d)
			return
		}
		domains = append(domains, d)
	}
	for _, i := range in.TrustIssuers {
		if i = strings.TrimSpace(i); i != "" && len(i) <= 200 && !slices.Contains(issuers, i) {
			issuers = append(issuers, i)
		}
	}
	if len(domains) > 50 || len(issuers) > 50 {
		writeErr(w, http.StatusUnprocessableEntity, "invalid", "Höchstens 50 Domains und 50 Aussteller")
		return
	}
	in.Domains, in.TrustIssuers = domains, issuers
	s.ctMu.Lock()
	defer s.ctMu.Unlock()
	data, _ := json.MarshalIndent(in, "", "  ")
	if err := os.WriteFile(s.ctFile(), data, 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	st := s.loadCTState()
	for _, c := range st.Certs {
		if (c.State == ctForeign || c.State == ctBefore) && slices.Contains(issuers, ctlog.Organization(c.Issuer)) {
			c.State = ctTrusted
		}
	}
	if err := s.saveCTState(st); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.handleCTGet(w, r)
}

func (s *Server) handleCTCheck(w http.ResponseWriter, r *http.Request) {
	if !s.loadCT().Enabled {
		writeErr(w, http.StatusConflict, "off", "Die Überwachung ist aus")
		return
	}
	_ = s.checkCT(r.Context())
	s.handleCTGet(w, r)
}

// handleCTKnown marks a certificate as the operator's own.
func (s *Server) handleCTKnown(w http.ResponseWriter, r *http.Request) {
	s.ctMu.Lock()
	defer s.ctMu.Unlock()
	st := s.loadCTState()
	c := st.Certs[r.PathValue("serial")]
	if c == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Zertifikat nicht gefunden")
		return
	}
	c.State = ctKnown
	if err := s.saveCTState(st); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.raiseAlarm(AlarmForeignCert, c.Serial, true, "Zertifikat als bekannt markiert: "+strings.Join(c.Names[:min(len(c.Names), 5)], ", "), "")
	s.handleCTGet(w, r)
}
