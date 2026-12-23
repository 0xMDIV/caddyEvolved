package api

import (
	"fmt"
	"net/http"
	"os"

	"caddyevolved/i18n"
	"caddyevolved/internal/presets"
	"caddyevolved/internal/score"
	"caddyevolved/internal/sites"
)

// Security score per site (H4, internal/score).

func (s *Server) scoreEnv() score.Env {
	list, _ := s.loadPresets()
	acls, _ := s.Sites.ListACL()
	g := s.loadGlobal()
	g.Normalize()
	return score.Env{Global: g, ACLs: acls, Presets: list, DNS: len(s.Sites.Options().Caps.DNS) > 0}
}

type siteGrade struct {
	Grade  string `json:"grade"`
	Points int    `json:"points"`
}

// siteGrades is the short form for the list and the metrics; sites that
// cannot be rated are missing.
func (s *Server) siteGrades(list []sites.Site) map[string]siteGrade {
	env := s.scoreEnv()
	out := map[string]siteGrade{}
	for _, x := range list {
		if r := score.Rate(x, env); r.Grade != "" {
			out[x.ID] = siteGrade{r.Grade, r.Points}
		}
	}
	return out
}

// checkOut adds the English texts for tools and what a fix still needs.
type checkOut struct {
	score.Check
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	BuildNeeded bool   `json:"buildNeeded,omitempty"`
}

func (s *Server) handleSiteScore(w http.ResponseWriter, r *http.Request) {
	site, err := s.Sites.Get(r.PathValue("id"))
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	env := s.scoreEnv()
	res := score.Rate(site, env)
	mods := s.moduleSet(r.Context())
	checks := []checkOut{}
	for _, c := range res.Checks {
		o := checkOut{Check: c, Title: i18n.T("en", "score."+c.ID+".title", nil), Detail: i18n.T("en", "score."+c.ID+"."+c.State, nil)}
		if c.Fix != nil && c.Fix.Preset != "" {
			if p, ok := presets.Find(env.Presets, c.Fix.Preset); ok {
				_, o.BuildNeeded = s.presetPluginStates(p, mods)
			}
		}
		checks = append(checks, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": res.Site, "grade": res.Grade, "points": res.Points, "checks": checks})
}

// handleScoreFix previews or applies the fix of one check, through the same
// path as presets (diff, validate and reload, undo in the preset history).
func (s *Server) handleScoreFix(apply bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		site, err := s.Sites.Get(r.PathValue("id"))
		if err != nil {
			s.siteError(w, r, err)
			return
		}
		env := s.scoreEnv()
		for _, c := range score.Rate(site, env).Checks {
			if c.ID != r.PathValue("check") || c.Fix == nil {
				continue
			}
			var p presets.ConfigPreset
			if c.Fix.Patch != nil {
				p = *c.Fix.Patch
			} else if found, ok := presets.Find(env.Presets, c.Fix.Preset); ok {
				p = found
			} else {
				break
			}
			pl, ok := s.planPreset(w, r, env.Presets, p, []string{site.ID})
			switch {
			case !ok:
			case apply:
				s.applyPreset(w, r, pl)
			default:
				s.previewPreset(w, r, pl)
			}
			return
		}
		writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("%s: %v", r.PathValue("check"), os.ErrNotExist))
	}
}
