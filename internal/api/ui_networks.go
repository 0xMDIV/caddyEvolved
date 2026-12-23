package api

import (
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A pending policy is never persisted. Restart or timeout restores the old one.
type uiNetworkTrial struct {
	sync.Mutex
	token string
	peer  string
	rules string
	until time.Time
}

func (s *Server) networkFile() string { return filepath.Join(s.Paths.Etc, "webui-networks.txt") }

func (s *Server) uiRules() (string, error) {
	if s.uiAccess.until.After(time.Now()) {
		return s.uiAccess.rules, nil
	}
	data, err := os.ReadFile(s.networkFile())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(data), err
}

func allowedUIAddress(ip, rules string) bool {
	if rules == "" {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	allowed := false
	for _, str := range strings.Fields(rules) {
		prefix, err := netip.ParsePrefix(str)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return false
		}
		if prefix.Contains(addr.Unmap()) {
			allowed = true
		}
	}
	return allowed
}

// Caddy uses these non-management handlers on the same listener. They
// still perform their own peer, site and token checks.
func (s *Server) localCaddyCallback(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/guest", "/api/site-login", "/api/site-auth", "/api/cf-access/verify", "/api/status-page":
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip, err := netip.ParseAddr(host)
		return err == nil && (ip.IsLoopback() || host == s.Bind)
	}
	return false
}

func (s *Server) uiPeerAllowed(remote string) bool {
	s.uiAccess.Lock()
	defer s.uiAccess.Unlock()
	rules, err := s.uiRules()
	ip, _, _ := net.SplitHostPort(remote)
	return err == nil && allowedUIAddress(ip, rules)
}

func (s *Server) handleUINetworks(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		writeErr(w, 400, "bad_request", "No peer address")
		return
	}
	var input struct {
		Rules   *string `json:"rules"`
		Confirm string  `json:"confirm"`
	}
	if r.Method == "PUT" && decode(r, &input) != nil {
		writeErr(w, 400, "bad_request", "Invalid request")
		return
	}
	t := &s.uiAccess
	t.Lock()
	defer t.Unlock()
	rules, err := s.uiRules()
	if err != nil || !allowedUIAddress(ip, rules) {
		writeErr(w, 403, "forbidden", "Network policy")
		return
	}
	if r.Method == "PUT" {
		if input.Confirm != "" {
			if t.token != input.Confirm || t.peer != ip || !t.until.After(time.Now()) {
				writeErr(w, 409, "expired", "Trial expired")
				return
			}
			file, err := os.CreateTemp(s.Paths.Etc, ".networks-*")
			if err == nil {
				defer os.Remove(file.Name())
				_, err = file.WriteString(rules)
				closeErr := file.Close()
				if err == nil {
					err = closeErr
				}
				if err == nil {
					err = os.Rename(file.Name(), s.networkFile())
				}
			}
			if err != nil {
				writeErr(w, 500, "write", "Cannot persist policy")
				return
			}
			t.until = time.Time{}
			t.token = ""
		} else {
			if input.Rules == nil || len(*input.Rules) > 4096 || t.until.After(time.Now()) {
				writeErr(w, 409, "bad_settings", "Missing policy, oversized input or active trial")
				return
			}
			rules = strings.Join(strings.Fields(*input.Rules), "\n")
			if !allowedUIAddress(ip, rules) {
				writeErr(w, 400, "bad_settings", "Use valid network prefixes including the current connection")
				return
			}
			t.rules = rules
			t.token = rand.Text()
			t.peer = ip
			t.until = time.Now().Add(90 * time.Second)
		}
	}
	result := map[string]any{"peer": ip, "rules": rules}
	if t.until.After(time.Now()) && t.peer == ip {
		result["token"] = t.token
		result["until"] = t.until
	}
	writeJSON(w, 200, result)
}
