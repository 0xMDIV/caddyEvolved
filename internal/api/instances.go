package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sites"
)

// Several instances in one web interface (J4). Pages of another instance
// are this interface with its calls passed on, using an API token from there.

type instance struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
	// Fingerprint pins a self-signed certificate (SHA-256, hex).
	Fingerprint string `json:"fingerprint,omitempty"`
	ShareBans   bool   `json:"shareBans"`
	ShareLists  bool   `json:"shareLists"`
	// Pushed is what the last sync put there, so that it can be taken back.
	Pushed *sharedLists `json:"pushed,omitempty"`
	Synced time.Time    `json:"synced,omitzero"`
}

type sharedLists struct {
	Block    []string           `json:"block"`
	NeverBan []string           `json:"neverBan"`
	Lists    []string           `json:"lists"`
	Custom   []sites.CustomList `json:"customLists"`
}

type instanceState struct {
	mu      sync.Mutex // the file
	syncing sync.Mutex
	once    sync.Once
	bans    chan autoban.Ban
	errs    sync.Map // id → last sync error
}

const (
	reasonShared = "shared" // a ban that came from another instance; not passed on again
	maxInstances = 20
)

var reInstanceID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// unknownCert asks to confirm a certificate no authority vouches for.
type unknownCert struct{ fingerprint string }

func (e *unknownCert) Error() string {
	return "TLS-Zertifikat der Instanz nicht bestätigt: " + e.fingerprint
}

func (s *Server) instanceFile() string { return filepath.Join(s.Paths.Etc, "instances.json") }

func (s *Server) loadInstances() []instance {
	s.instances.mu.Lock()
	defer s.instances.mu.Unlock()
	return s.readInstances()
}

func (s *Server) readInstances() []instance {
	var list []instance
	if data, err := os.ReadFile(s.instanceFile()); err == nil {
		_ = json.Unmarshal(data, &list)
	}
	return list
}

func (s *Server) changeInstances(f func([]instance) ([]instance, error)) error {
	s.instances.mu.Lock()
	defer s.instances.mu.Unlock()
	list, err := f(s.readInstances())
	if err != nil {
		return err
	}
	return writeFileAtomic(s.instanceFile(), list)
}

func (s *Server) instanceByID(id string) (instance, bool) {
	list := s.loadInstances()
	if i := slices.IndexFunc(list, func(x instance) bool { return x.ID == id }); i >= 0 {
		return list[i], true
	}
	return instance{}, false
}

func (i instance) transport() *http.Transport {
	t := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
	if i.Fingerprint != "" {
		// Exactly this certificate, checked instead of its issuer and name.
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || fingerprint(cs.PeerCertificates[0].Raw) != i.Fingerprint {
				return errors.New("die Instanz zeigt ein anderes TLS-Zertifikat als bestätigt – Verbindung abgelehnt")
			}
			return nil
		}}
	}
	return t
}

func fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// call sends one request to the instance and decodes the answer into out.
func (i instance) call(ctx context.Context, method, p string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, i.URL+p, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+i.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderGate, "1")
	c := http.Client{Transport: i.transport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) && i.Fingerprint == "" && len(ce.UnverifiedCertificates) > 0 {
			return &unknownCert{fingerprint(ce.UnverifiedCertificates[0].Raw)}
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if resp.StatusCode == http.StatusUnauthorized {
			e.Error = "Das API-Token gilt dort nicht"
		}
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, cutText(e.Error, 300))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("unter der Adresse antwortet kein caddyEvolved")
		}
	}
	return nil
}

func cutText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

type instanceView struct {
	instance
	HasToken bool   `json:"hasToken"`
	Online   bool   `json:"online"`
	Version  string `json:"version,omitempty"`
	Sites    int    `json:"sites"`
	Down     int    `json:"down"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) viewInstance(ctx context.Context, i instance) instanceView {
	v := instanceView{instance: i, HasToken: i.Token != ""}
	v.Token, v.Pushed = "", nil
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var ver struct{ Version string }
	var list struct{ Sites []struct{ ID string } }
	var back struct{ Backends []struct{ State string } }
	err := i.call(ctx, http.MethodGet, "/api/version", nil, &ver)
	if err == nil {
		err = i.call(ctx, http.MethodGet, "/api/sites", nil, &list)
	}
	if err != nil {
		v.Error = errText(err)
		return v
	}
	v.Online, v.Version, v.Sites = true, ver.Version, len(list.Sites)
	if i.call(ctx, http.MethodGet, "/api/backends", nil, &back) == nil {
		for _, b := range back.Backends {
			if b.State == "down" {
				v.Down++
			}
		}
	}
	if e, ok := s.instances.errs.Load(i.ID); ok {
		v.Error, _ = e.(string)
	}
	return v
}

func (s *Server) handleInstances(w http.ResponseWriter, r *http.Request) {
	list := s.loadInstances()
	out := make([]instanceView, len(list))
	var wg sync.WaitGroup
	for n, i := range list {
		wg.Go(func() { out[n] = s.viewInstance(r.Context(), i) })
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"instances": out})
}

func (s *Server) handleInstanceSave(w http.ResponseWriter, r *http.Request) {
	var in instance
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.ID, in.Name, in.Token = r.PathValue("id"), strings.TrimSpace(in.Name), strings.TrimSpace(in.Token)
	in.URL = strings.TrimRight(strings.TrimSpace(in.URL), "/")
	in.Fingerprint, in.Pushed, in.Synced = strings.ToLower(strings.TrimSpace(in.Fingerprint)), nil, time.Time{}
	if old, ok := s.instanceByID(in.ID); ok {
		// The token is never sent to another address than the one it was for.
		if in.Token == "" && in.URL == old.URL && (in.Fingerprint == "" || in.Fingerprint == old.Fingerprint) {
			in.Token, in.Fingerprint = old.Token, old.Fingerprint
		}
		if in.URL == old.URL {
			in.Pushed, in.Synced = old.Pushed, old.Synced
		}
	}
	u, err := url.Parse(in.URL)
	msg := ""
	switch {
	case !reInstanceID.MatchString(in.ID):
		msg = "Kennung: nur a-z, 0-9 und Bindestrich"
	case in.Name == "" || len([]rune(in.Name)) > 60:
		msg = "Name angeben (höchstens 60 Zeichen)"
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "":
		msg = "Adresse wie https://192.168.1.10:8484 angeben"
	case !strings.HasPrefix(in.Token, auth.TokenPrefix):
		msg = "API-Token der anderen Instanz angeben"
	case in.Fingerprint != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(in.Fingerprint):
		msg = "Fingerabdruck ungültig"
	}
	if msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_settings", msg)
		return
	}
	// Without the token first: it must not reach an unconfirmed server.
	probe := in
	probe.Token = ""
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var ver struct{ Name, Version string }
	if err = probe.call(ctx, http.MethodGet, "/api/version", nil, &ver); err == nil && ver.Version == "" {
		err = errors.New("unter der Adresse antwortet kein caddyEvolved")
	}
	if err == nil {
		err = in.call(ctx, http.MethodGet, "/api/sites", nil, nil)
	}
	var unknown *unknownCert
	if errors.As(err, &unknown) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "fingerprint": unknown.fingerprint})
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "instance_failed", errText(err))
		return
	}
	err = s.changeInstances(func(list []instance) ([]instance, error) {
		if i := slices.IndexFunc(list, func(x instance) bool { return x.ID == in.ID }); i >= 0 {
			list[i] = in
			return list, nil
		}
		if len(list) >= maxInstances {
			return nil, fmt.Errorf("höchstens %d Instanzen", maxInstances)
		}
		return append(list, in), nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_settings", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "instance", OK: true, Summary: "Instanz " + in.Name + " gespeichert"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changeInstances(func(list []instance) ([]instance, error) {
		next := slices.DeleteFunc(slices.Clone(list), func(x instance) bool { return x.ID == id })
		if len(next) == len(list) {
			return nil, os.ErrNotExist
		}
		return next, nil
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "Diese Instanz gibt es nicht")
		return
	}
	s.instances.errs.Delete(id)
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "instance", OK: true, Summary: "Instanz " + id + " entfernt"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleInstanceProxy passes a call on. Cookies of either side stay out.
func (s *Server) handleInstanceProxy(w http.ResponseWriter, r *http.Request) {
	i, ok := s.instanceByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "Diese Instanz gibt es nicht")
		return
	}
	rest := r.PathValue("path")
	first, _, _ := strings.Cut(rest, "/")
	if path.Clean("/"+rest) != "/"+strings.TrimSuffix(rest, "/") || slices.Contains([]string{"login", "logout", "session", "instances", "push", "mcp"}, first) {
		writeErr(w, http.StatusForbidden, "not_remote", "Das geht nur auf der Instanz selbst")
		return
	}
	target, err := url.Parse(i.URL)
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	p := httputil.ReverseProxy{
		Transport: i.transport(), FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			keep := http.Header{}
			for _, h := range []string{"Accept", "Content-Type", "Last-Event-Id", "X-Caddyevolved-Lang", "X-Backup-Passphrase"} {
				if v := pr.In.Header.Get(h); v != "" {
					keep.Set(h, v)
				}
			}
			keep.Set("Authorization", "Bearer "+i.Token)
			keep.Set(HeaderGate, "1")
			keep.Set("User-Agent", "caddyEvolved")
			pr.Out.Header = keep
			pr.Out.URL = &url.URL{Scheme: target.Scheme, Host: target.Host, Path: "/api/" + rest, RawQuery: pr.In.URL.RawQuery}
			if esc := pr.In.URL.EscapedPath(); esc != "" {
				if _, raw, ok := strings.Cut(strings.TrimPrefix(esc, "/api/instances/"), "/api/"); ok {
					pr.Out.URL.RawPath = "/api/" + raw
				}
			}
			pr.Out.Host = target.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			h := http.Header{}
			for _, k := range []string{"Content-Type", "Content-Length", "Content-Encoding", "Content-Disposition"} {
				if v := resp.Header.Get(k); v != "" {
					h.Set(k, v)
				}
			}
			// Opened as a page it must not act as this web interface.
			h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Cache-Control", "no-store")
			resp.Header = h
			if resp.StatusCode == http.StatusUnauthorized {
				return errors.New("Das API-Token gilt dort nicht") // not a logout here
			}
			if resp.StatusCode/100 == 3 {
				return errors.New("unerwartete Weiterleitung")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeErr(w, http.StatusBadGateway, "instance_failed", i.Name+": "+errText(err))
		},
	}
	p.ServeHTTP(w, r)
}

// ---- shared bans and lists ---------------------------------------------------

func (s *Server) banQueue() chan autoban.Ban {
	s.instances.once.Do(func() { s.instances.bans = make(chan autoban.Ban, 1000) })
	return s.instances.bans
}

// shareBan passes a new ban on; it never blocks.
func (s *Server) shareBan(b autoban.Ban) {
	if b.Reason == reasonShared {
		return
	}
	select {
	case s.banQueue() <- b:
	default:
	}
}

func (s *Server) deliverBan(ctx context.Context, i instance, b autoban.Ban) {
	if !b.Until.IsZero() && !b.Until.After(time.Now()) {
		return
	}
	hours := 720
	if !b.Until.IsZero() {
		hours = min(720, max(1, int((time.Until(b.Until)+59*time.Minute)/time.Hour)))
	}
	host, _ := os.Hostname()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := i.call(ctx, http.MethodPost, "/api/firewall/bans", map[string]any{"ip": b.IP, "hours": hours, "shared": true, "reason": cutText(host+": "+b.Reason+" "+b.Detail, 280)}, nil)
	if err != nil {
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "instance", OK: false, Summary: "Sperre " + b.IP + " nicht an " + i.Name + " übergeben", Error: errText(err)})
	}

}

// Each peer has an ordered, bounded queue. Resolve its current settings
// before delivery, so disabling sharing also stops queued notifications.
func (s *Server) forwardBans(ctx context.Context) {
	queues := map[string]chan autoban.Ban{}
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-s.banQueue():
			peers := s.loadInstances()
			for id, q := range queues {
				if !slices.ContainsFunc(peers, func(p instance) bool { return p.ID == id && p.ShareBans }) {
					close(q)
					delete(queues, id)
				}
			}
			for _, peer := range peers {
				if !peer.ShareBans {
					continue
				}
				q := queues[peer.ID]
				if q == nil {
					q = make(chan autoban.Ban, 256)
					queues[peer.ID] = q
					go s.peerBans(ctx, peer.ID, q)
				}
				select {
				case q <- b:
				default:
					s.Events.Record(events.Event{Kind: events.KindBackground, Step: "instance", Summary: "Warteschlange voll: " + peer.Name})
				}
			}
		}
	}
}

func (s *Server) peerBans(ctx context.Context, id string, q <-chan autoban.Ban) {
	for {
		select {
		case <-ctx.Done():
			return
		case b, ok := <-q:
			if !ok {
				return
			}
			for _, p := range s.loadInstances() {
				if p.ID == id && p.ShareBans {
					s.deliverBan(ctx, p, b)
					break
				}
			}
		}
	}
}

func privateNet(s string) bool {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		return err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
	}
	a := p.Addr()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

func (s *Server) ownLists() sharedLists {
	f := s.loadGlobal().Firewall
	out := sharedLists{Block: f.Block, Lists: f.Lists, Custom: f.CustomLists}
	for _, e := range s.NeverBan.Entries() {
		// Aliases mean something else over there, so the networks go. LAN and
		// this host's own addresses protect themselves on each side.
		if (e.Spec != "" || e.Why == "home") && !privateNet(e.Net) {
			out.NeverBan = append(out.NeverBan, e.Net)
		}
	}
	return out
}

// merge takes back what was pushed before and adds what is wanted now;
// entries made over there stay.
func mergeShared(there, pushed, want []string) []string {
	out := slices.DeleteFunc(slices.Clone(there), func(x string) bool { return slices.Contains(pushed, x) && !slices.Contains(want, x) })
	for _, x := range want {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if t, ok := x.(string); ok {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) syncInstance(ctx context.Context, i instance) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	// A map keeps rules this version does not know.
	var got struct{ Firewall map[string]any }
	if err := i.call(ctx, http.MethodGet, "/api/firewall", nil, &got); err != nil {
		return err
	}
	if got.Firewall == nil {
		return errors.New("Firewall der Instanz nicht lesbar")
	}
	if on, _ := got.Firewall["enabled"].(bool); !on {
		return errors.New("die Firewall ist dort ausgeschaltet")
	}
	want, last := s.ownLists(), sharedLists{}
	if i.Pushed != nil {
		last = *i.Pushed
	}
	before, _ := json.Marshal(got.Firewall)
	taken := last // what counts as ours: only what was not there already
	set := func(key string, pushed *[]string, want []string) {
		there := toStrings(got.Firewall[key])
		if next := mergeShared(there, *pushed, want); len(next) > 0 {
			got.Firewall[key] = next
		} else {
			delete(got.Firewall, key)
		}
		var ours []string
		for _, x := range want {
			if slices.Contains(*pushed, x) || !slices.Contains(there, x) {
				ours = append(ours, x)
			}
		}
		*pushed = ours
	}
	set("block", &taken.Block, want.Block)
	set("neverBan", &taken.NeverBan, want.NeverBan)
	set("lists", &taken.Lists, want.Lists)
	custom, _ := got.Firewall["customLists"].([]any)
	id := func(v any) string { m, _ := v.(map[string]any); t, _ := m["id"].(string); return t }
	has := func(l []sites.CustomList, id string) bool {
		return slices.ContainsFunc(l, func(c sites.CustomList) bool { return c.ID == id })
	}
	taken.Custom = nil
	next := []any{}
	for _, c := range custom {
		if !has(last.Custom, id(c)) {
			next = append(next, c)
		}
	}
	for _, c := range want.Custom {
		if !slices.ContainsFunc(next, func(v any) bool { return id(v) == c.ID }) {
			next = append(next, c)
			taken.Custom = append(taken.Custom, c)
		}
	}
	if len(next) > 0 {
		got.Firewall["customLists"] = next
	} else {
		delete(got.Firewall, "customLists")
	}
	if after, _ := json.Marshal(got.Firewall); !sameJSON(before, after) {
		if err := i.call(ctx, http.MethodPut, "/api/firewall", got.Firewall, nil); err != nil {
			return err
		}
	}
	return s.changeInstances(func(list []instance) ([]instance, error) {
		for n := range list {
			if list[n].ID == i.ID && list[n].URL == i.URL {
				list[n].Pushed, list[n].Synced = &taken, time.Now().UTC()
			}
		}
		return list, nil
	})
}

func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	p, _ := json.Marshal(x)
	q, _ := json.Marshal(y)
	return bytes.Equal(p, q)
}

func (s *Server) syncAll(ctx context.Context, only string) error {
	s.instances.syncing.Lock()
	defer s.instances.syncing.Unlock()
	var errs []error
	for _, i := range s.loadInstances() {
		if !i.ShareLists || only != "" && i.ID != only {
			continue
		}
		if err := s.syncInstance(ctx, i); err != nil {
			s.instances.errs.Store(i.ID, errText(err))
			errs = append(errs, fmt.Errorf("%s: %w", i.Name, err))
		} else {
			s.instances.errs.Delete(i.ID)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) handleInstanceSync(w http.ResponseWriter, r *http.Request) {
	if err := s.syncAll(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadGateway, "instance_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) instanceLoop(ctx context.Context) {
	go s.forwardBans(ctx)
	tick := time.NewTicker(2 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = s.syncAll(ctx, "") // shown at the instance
		}
	}
}
