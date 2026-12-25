package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/config"
)

type diagnosticRun struct {
	At      time.Time       `json:"at"`
	Scope   string          `json:"scope"`
	Checked int             `json:"checked"`
	Counts  json.RawMessage `json:"counts"`
}

func (d *diagnosticReport) recordRun(fresh []diagnosticIssue) {
	run := diagnosticRun{At: d.Last, Scope: d.Scope, Checked: d.Checked, Counts: json.RawMessage(diagnosticPayload(fresh))}
	d.History = append([]diagnosticRun{run}, d.History[:min(len(d.History), 49)]...)
}

// Expose only the deterministic projection, never provider output or settings.
func (s *Server) handleDiagnosticFindings(w http.ResponseWriter, r *http.Request) {
	d, err := s.readDiagnostics()
	if err != nil {
		writeErr(w, 500, "read", "Cannot load diagnostics")
		return
	}
	type finding struct {
		diagnosticIssue
		Muted bool `json:"muted"`
	}
	site := r.URL.Query().Get("site")
	issues := []finding{}
	for _, i := range d.Issues {
		if site == "" || site == i.Site {
			issues = append(issues, finding{i, slices.Contains(d.Options.Muted, i.Site+"|"+i.Host+"|"+i.Code)})
		}
	}
	writeJSON(w, 200, map[string]any{"last": d.Last, "lastFull": d.LastFull, "scope": d.Scope, "checked": d.Checked, "issues": issues})
}

func (s *Server) handleDiagnosticHistory(w http.ResponseWriter, r *http.Request) {
	d, err := s.readDiagnostics()
	if err != nil {
		writeErr(w, 500, "read", "Cannot load diagnostics")
		return
	}
	if d.History == nil {
		d.History = []diagnosticRun{}
	}
	writeJSON(w, 200, map[string]any{"runs": d.History})
}

func canReadDiagnosticStatus(sess Session) bool {
	return sess.Token == "" || areaAllowed(sess.Areas, auth.AreaStatus)
}

func (s *Server) handleDiagnosticPreview(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	if !canReadDiagnosticStatus(sess) {
		writeErr(w, 403, "token_area", "Status and sites access required")
		return
	}
	q := r.URL.Query()
	id, code := q.Get("site"), q.Get("code")
	if id == "" || code == "" {
		writeErr(w, 400, "bad_request", "Site and finding code required")
		return
	}
	d, err := s.readDiagnostics()
	if err != nil {
		writeErr(w, 500, "read", "Cannot load diagnostics")
		return
	}
	if !slices.ContainsFunc(d.Issues, func(i diagnosticIssue) bool { return i.Site == id && i.Code == code }) {
		writeErr(w, 409, "changed_since", "Run diagnostics again")
		return
	}
	st, err := s.Sites.Get(id)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	state, _ := config.LoadState(s.Paths.StateFile)
	patch := s.availableDiagnosticPatch(r.Context(), st, code, state)
	if patch == "" {
		writeErr(w, 409, "no_repair", "No applicable repair")
		return
	}
	before := map[string]any{"upstreamInsecure": st.UpstreamInsecure}
	if code != "unverified" {
		before = map[string]any{"tls": st.TLS, "dnsProvider": st.DNSProvider}
	}
	writeJSON(w, 200, map[string]any{"site": id, "code": code, "before": before, "after": json.RawMessage(patch)})
}
