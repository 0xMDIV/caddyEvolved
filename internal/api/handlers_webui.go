package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/config"
	"caddyevolved/internal/events"
	"caddyevolved/internal/platform"
	"caddyevolved/internal/sites"
)

// WebUI access (G3): where the UI listens, which certificate it shows, and
// optionally a LAN-only site in caddy with a real certificate in front.

const webUISiteID = "caddyevolved-ui"
const lanOnlyACL = "lan-only"

func (s *Server) customCertMarker() string { return filepath.Join(s.Paths.Etc, "ui.custom") }

// hasCustomCert: the operator's own certificate replaces the self-signed
// one and is never regenerated.
func (s *Server) hasCustomCert() bool {
	_, err := os.Stat(s.customCertMarker())
	return err == nil
}

func certInfo(certPEM []byte) (subject string, notAfter time.Time) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", time.Time{}
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}
	}
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return strings.Join(names, ", "), c.NotAfter
}

func uiBindChoices() []string {
	out := []string{"0.0.0.0", "::", "127.0.0.1"}
	for _, ip := range localAddresses() {
		if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			out = append(out, ip.String())
		}
	}
	return out
}

// webUIUpstream is where caddy reaches this daemon as it listens now:
// ListenAndServe speaks TLS only on a routable address.
func (s *Server) webUIUpstream() (addr string, withTLS bool) {
	host := s.Bind
	switch host {
	case "", "0.0.0.0", "::", "[::]", "localhost":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, fmt.Sprint(s.Port)), !s.Insecure && routable(s.Bind)
}

// syncWebUISite points the published site at the current address after the
// bind address changed.
func (s *Server) syncWebUISite(ctx context.Context) {
	site, err := s.Sites.Get(webUISiteID)
	if err != nil {
		return
	}
	addr, withTLS := s.webUIUpstream()
	if slices.Equal(site.Upstreams, []string{addr}) && site.UpstreamTLS == withTLS {
		return
	}
	site.Upstreams, site.UpstreamTLS, site.UpstreamInsecure = []string{addr}, withTLS, withTLS
	var reloaded bool
	_, err = s.Sites.Upsert(ctx, site, false, s.siteCommit(&reloaded))
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "webui", OK: err == nil, Error: errText(err),
		Summary: "WebUI-Site auf " + addr + " umgestellt"})
}

func (s *Server) handleWebUIGet(w http.ResponseWriter, r *http.Request) {
	st, _ := config.LoadState(s.Paths.StateFile)
	bind := st.UIBind
	if bind == "" {
		bind = s.Bind
	}
	certPEM, _ := os.ReadFile(s.certFile())
	subject, until := certInfo(certPEM)
	out := map[string]any{
		"bind": bind, "running": s.Bind, "port": s.Port, "choices": uiBindChoices(),
		"customCert": s.hasCustomCert(), "certNames": subject, "certExpires": until, "tls": !s.Insecure,
		"container": platform.InContainer(),
	}
	if site, err := s.Sites.Get(webUISiteID); err == nil {
		out["published"] = map[string]any{"host": strings.Join(site.Domains, ", "), "tls": site.TLS, "enabled": site.Enabled}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleWebUIBind stores the bind address; it applies on the next start.
func (s *Server) handleWebUIBind(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Bind string `json:"bind"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if platform.InContainer() {
		writeErr(w, http.StatusConflict, "container", "Im Container bestimmt die Port-Freigabe (docker -p), wo die WebUI erreichbar ist")
		return
	}
	if !slices.Contains(uiBindChoices(), in.Bind) {
		writeErr(w, http.StatusBadRequest, "invalid", "Adresse: 0.0.0.0 (alle), ::, 127.0.0.1 oder eine Adresse dieses Servers")
		return
	}
	st, err := config.LoadState(s.Paths.StateFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.fail(w, r, err, 0)
		return
	}
	st.UIBind = in.Bind
	if err := config.SaveState(s.Paths.StateFile, st); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "webui", OK: true, Summary: "WebUI lauscht nach dem Neustart auf " + in.Bind})
	writeJSON(w, http.StatusOK, map[string]any{"bind": in.Bind, "restartNeeded": in.Bind != s.Bind})
}

// handleWebUICert installs the operator's certificate (PEM, with key).
func (s *Server) handleWebUICert(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	if r.Method == http.MethodDelete {
		_ = os.Remove(s.customCertMarker())
		certPEM, keyPEM, err := s.generateCert()
		if err == nil {
			err = os.WriteFile(s.keyFile(), keyPEM, 0o600)
		}
		if err == nil {
			err = os.WriteFile(s.certFile(), certPEM, 0o644)
		}
		if err != nil {
			s.fail(w, r, err, 0)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"customCert": false, "restartNeeded": true})
		return
	}
	var in struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	pair, err := tls.X509KeyPair([]byte(in.Cert), []byte(in.Key))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", "Zertifikat und Schlüssel passen nicht zusammen oder sind kein PEM: "+errText(err))
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().After(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		writeErr(w, http.StatusBadRequest, "invalid", "Zertifikat ist abgelaufen oder noch nicht gültig")
		return
	}
	if err := os.WriteFile(s.keyFile(), []byte(in.Key), 0o600); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	if err := os.WriteFile(s.certFile(), []byte(in.Cert), 0o644); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	_ = os.WriteFile(s.customCertMarker(), []byte("eigenes Zertifikat – wird nicht erneuert\n"), 0o644)
	subject, until := certInfo([]byte(in.Cert))
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "webui", OK: true, Summary: "Eigenes WebUI-Zertifikat für " + subject})
	writeJSON(w, http.StatusOK, map[string]any{"customCert": true, "certNames": subject, "certExpires": until, "restartNeeded": true})
}

// handleWebUIPublish puts the UI behind caddy under a host name: a proxy
// site to this daemon, reachable only from private networks.
func (s *Server) handleWebUIPublish(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Host string `json:"host"`
		TLS  string `json:"tls"` // auto (ACME, needs DNS challenge for LAN-only names) | internal
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.Host = strings.ToLower(strings.TrimSpace(in.Host))
	if in.TLS != sites.TLSInternal {
		in.TLS = sites.TLSAuto
	}
	if in.Host == "" || strings.ContainsAny(in.Host, "/: ") || net.ParseIP(in.Host) != nil || !strings.Contains(in.Host, ".") {
		writeErr(w, http.StatusBadRequest, "invalid", "Hostname wie caddy.lan.example.com")
		return
	}
	ctx := r.Context()
	var reloaded bool
	acls, _ := s.Sites.ListACL()
	if !slices.ContainsFunc(acls, func(a sites.AccessList) bool { return a.ID == lanOnlyACL }) {
		acl := sites.AccessList{ID: lanOnlyACL, Name: "Nur LAN", Allow: []string{"private_ranges"}}
		if _, err := s.Sites.UpsertACL(ctx, acl, true, nil); err != nil {
			s.fail(w, r, err, 0)
			return
		}
	}
	addr, withTLS := s.webUIUpstream()
	site, getErr := s.Sites.Get(webUISiteID)
	if errors.Is(getErr, os.ErrNotExist) {
		site = sites.Site{ID: webUISiteID, Mode: sites.ModeProxy, AccessList: lanOnlyACL}
	} else if getErr != nil {
		s.fail(w, r, getErr, 0)
		return
	} else if site.Mode != sites.ModeProxy || site.AccessList != lanOnlyACL {
		writeErr(w, http.StatusConflict, "site_conflict", "WebUI-Site hat eine andere Betriebsart oder Access List")
		return
	}
	site.Domains, site.TLS, site.Enabled = []string{in.Host}, in.TLS, true
	site.Upstreams, site.UpstreamTLS, site.UpstreamInsecure = []string{addr}, withTLS, withTLS
	if _, err := s.Sites.Upsert(ctx, site, getErr != nil, s.siteCommit(&reloaded)); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": webUISiteID, "host": in.Host, "reloaded": reloaded})
}
