package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"caddyevolved/i18n"
)

// uiPrefs are the WebUI preferences of the (single) admin user and the
// server default for new browsers and notifications.
type uiPrefs struct {
	Language        string `json:"language,omitempty"`
	DefaultLanguage string `json:"defaultLanguage"`
}

func (s *Server) uiPrefsFile() string { return filepath.Join(s.Paths.Etc, "ui.json") }

func (s *Server) loadUIPrefs() uiPrefs {
	p := uiPrefs{DefaultLanguage: i18n.Source}
	if data, err := os.ReadFile(s.uiPrefsFile()); err == nil {
		json.Unmarshal(data, &p)
	}
	if !i18n.Default.Has(p.DefaultLanguage) {
		p.DefaultLanguage = i18n.Source
	}
	if p.Language != "" && !i18n.Default.Has(p.Language) {
		p.Language = ""
	}
	return p
}

// requestLanguage is the language for answers to this request: the UI's
// X-CaddyEvolved-Lang header, the stored user choice, Accept-Language, the
// server default.
func (s *Server) requestLanguage(r *http.Request) string {
	if l := r.Header.Get("X-CaddyEvolved-Lang"); i18n.Default.Has(l) {
		return l
	}
	p := s.loadUIPrefs()
	if p.Language != "" {
		return p.Language
	}
	if a := r.Header.Get("Accept-Language"); a != "" {
		if l := i18n.Default.Match(a); l != i18n.Source || p.DefaultLanguage == i18n.Source {
			return l
		}
	}
	return p.DefaultLanguage
}

func glossaryTerms() []string {
	var out []string
	for _, t := range i18n.Glossary() {
		out = append(out, t.Term)
	}
	return out
}

func (s *Server) handleUIPrefs(w http.ResponseWriter, r *http.Request) {
	p := s.loadUIPrefs()
	writeJSON(w, http.StatusOK, map[string]any{"language": p.Language, "defaultLanguage": p.DefaultLanguage, "languages": i18n.Default.Languages()})
}

func (s *Server) handleUIPrefsPut(w http.ResponseWriter, r *http.Request) {
	var req uiPrefs
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if req.Language != "" && !i18n.Default.Has(req.Language) || req.DefaultLanguage != "" && !i18n.Default.Has(req.DefaultLanguage) {
		writeErrT(w, http.StatusBadRequest, "unknownLanguage", nil)
		return
	}
	p := s.loadUIPrefs()
	p.Language = req.Language
	if req.DefaultLanguage != "" {
		p.DefaultLanguage = req.DefaultLanguage
	}
	data, _ := json.MarshalIndent(p, "", "  ")
	if err := os.MkdirAll(s.Paths.Etc, 0o755); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	if err := os.WriteFile(s.uiPrefsFile(), data, 0o644); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	s.handleUIPrefs(w, r)
}
