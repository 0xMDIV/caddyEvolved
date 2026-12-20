package api

import (
	"net"
	"net/http"
	"strconv"

	"caddyevolved/internal/cfaccess"
)

// cfAccessBase is where caddy reaches caddyEvolved on this host.
func (s *Server) cfAccessBase() string {
	host := s.Bind
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "https"
	if s.Insecure {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(s.Port))
}

// handleCFAccessVerify is caddy's forward_auth target: 200 lets the request
// through, anything else refuses it. Only caddy on this host may ask.
func (s *Server) handleCFAccessVerify(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip == nil || !(ip.IsLoopback() || host == s.Bind) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, err := s.Sites.Get(r.URL.Query().Get("site"))
	if err != nil || st.CFAccess == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	tok := r.Header.Get(cfaccess.Header)
	if tok == "" {
		http.Error(w, "Cloudflare Access erforderlich", http.StatusForbidden)
		return
	}
	if err := s.cfAccess.Verify(r.Context(), tok, st.CFAccess.Team, st.CFAccess.AUD); err != nil {
		http.Error(w, "Cloudflare Access: "+err.Error(), http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusOK)
}
