package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/events"
	"caddyevolved/internal/plugins"
	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
	"caddyevolved/internal/textdiff"
)

// Recommended configurations (internal/presets): list, preview as a diff of
// the generated files, apply in one transaction, undo.

func (s *Server) presetDir() string { return filepath.Join(s.Paths.Etc, "presets") }
func (s *Server) appliedFile() string {
	return filepath.Join(s.Paths.StateDir, "presets", "applied.json")
}

var appliedMu sync.Mutex

// pluginState is a plugin a preset needs, and whether the binary has it.
type pluginState struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name"`
	Module   string `json:"module"`
	Repo     string `json:"repo,omitempty"`
	License  string `json:"license,omitempty"`
	Present  bool   `json:"present"`
	Catalog  bool   `json:"catalog"`
	ThirdPty bool   `json:"thirdParty"`
}

type presetOut struct {
	presets.ConfigPreset
	PluginState []pluginState `json:"pluginState"`
	BuildNeeded bool          `json:"buildNeeded"`
	// Available is false when this version cannot apply it (unknown
	// options, broken include); Problem says why.
	Available bool   `json:"available"`
	Problem   string `json:"problem,omitempty"`
}

func (s *Server) loadPresets() ([]presets.ConfigPreset, []string) {
	list, errs := presets.Load(s.presetDir())
	var problems []string
	for _, e := range errs {
		problems = append(problems, e.Error())
	}
	return list, problems
}

func (s *Server) presetPluginStates(p presets.ConfigPreset, mods map[string]bool) ([]pluginState, bool) {
	out := []pluginState{}
	missing := false
	for _, ref := range p.Plugins {
		st := pluginState{ID: ref.ID, Module: ref.Module, Repo: ref.Repo, License: ref.License, Name: ref.Module, ThirdPty: true}
		if e, ok := plugins.ByID(firstNonEmpty(ref.ID, ref.Module)); ok {
			st.ID, st.Name, st.Module, st.Catalog = e.ID, e.Name, e.Module, true
			if st.License == "" {
				st.License = e.License
			}
			st.Present = e.Registr != "" && mods[e.Registr]
		}
		if st.Repo == "" && st.Module != "" {
			st.Repo = "https://" + strings.TrimSuffix(strings.TrimSuffix(st.Module, "/v2"), "/v3")
		}
		if !st.Present {
			missing = true
		}
		out = append(out, st)
	}
	return out, missing
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

func (s *Server) moduleSet(ctx context.Context) map[string]bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	mods := map[string]bool{}
	if names, err := s.Caddy.ModuleNames(ctx, false); err == nil {
		for _, n := range names {
			mods[n] = true
		}
	}
	return mods
}

func (s *Server) handlePresetsList(w http.ResponseWriter, r *http.Request) {
	list, problems := s.loadPresets()
	g := s.loadGlobal()
	cur, _ := s.Sites.List()
	mods := s.moduleSet(r.Context())
	out := make([]presetOut, 0, len(list))
	for _, p := range list {
		o := presetOut{ConfigPreset: p, Available: true}
		o.PluginState, o.BuildNeeded = s.presetPluginStates(p, mods)
		if _, err := presets.Apply(list, p, g, cur, nil); err != nil {
			o.Available, o.Problem = false, err.Error()
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": out, "problems": problems, "customDir": s.presetDir()})
}

type presetRequest struct {
	Scanner bool `json:"scanner,omitempty"`
	Logins  bool `json:"logins,omitempty"`
	// Sites limits the site part to these ids; empty means every site.
	Sites []string `json:"sites,omitempty"`
}

// presetPlan is the configuration before and after a preset.
type presetPlan struct {
	preset presets.ConfigPreset
	res    presets.Result
	global sites.Global
	sites  []sites.Site
}

// planFor finds the preset of the request.
func (s *Server) planFor(w http.ResponseWriter, r *http.Request) (presetPlan, bool) {
	var req presetRequest
	if r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "preset", errText(err))
			return presetPlan{}, false
		}
	}
	list, _ := s.loadPresets()
	id := r.PathValue("id")
	p, ok := presets.Find(list, id)
	if !ok {
		writeErr(w, http.StatusNotFound, "preset", fmt.Sprintf("Preset %q: %v", id, os.ErrNotExist))
		return presetPlan{}, false
	}
	var ids []string
	if len(req.Sites) > 0 {
		ids = req.Sites
	}
	if p.App != nil && ids == nil {
		writeErr(w, http.StatusBadRequest, "preset", "App-Vorlage: Site angeben, zu der die App gehört")
		return presetPlan{}, false
	}
	if req.Scanner || req.Logins {
		if p.App == nil || len(ids) == 0 {
			writeErr(w, 400, "preset", "Select an app target")
			return presetPlan{}, false
		}
		if req.Logins {
			module, ok := plugins.ByID("rate-limit")
			if !ok || !s.moduleSet(r.Context())[module.Registr] {
				writeErr(w, 409, "preset", "The rate-limit module is required")
				return presetPlan{}, false
			}
		}
	}
	pl, ok := s.planPreset(w, r, list, p, ids)
	if !ok || (!req.Scanner && !req.Logins) {
		return pl, ok
	}
	pl.res.ChangedSites = nil
	for i, st := range pl.res.Sites {
		if !slices.Contains(ids, st.ID) {
			continue
		}
		if st.Mode != sites.ModeProxy || st.Staging != nil || (pl.sites[i].App != "" && pl.sites[i].App != st.App) {
			writeErr(w, 409, "preset", "Incompatible app target")
			return presetPlan{}, false
		}
		configureAppProtection(&st, req)
		pl.res.Sites[i] = st
		if !sameJSONValue(st, pl.sites[i]) {
			pl.res.ChangedSites = append(pl.res.ChangedSites, st.ID)
		}
	}
	return pl, true
}

// Add protection without replacing custom path buckets, origin or WAF settings.
func configureAppProtection(st *sites.Site, req presetRequest) {
	if req.Scanner && st.Scanner == nil {
		st.Scanner = &sites.ScannerPolicy{Action: "block", Groups: []string{"general", "wordpress", "java", "debug"}}
	}
	if !req.Logins {
		return
	}
	groups := map[string][][]string{
		"vaultwarden": {{"/identity/connect/token"}, {"/identity/accounts/prelogin", "/api/accounts/prelogin"}},
		"n8n":         {{"/rest/login"}},
		"immich":      {{"/api/auth/login"}},
	}[st.App]
	if len(groups) == 0 {
		return
	}
	if st.RateLimit == nil {
		st.RateLimit = &sites.RateLimit{Enabled: true, Events: 1200, Window: "1m"}
	}
	for _, paths := range groups {
		var added []string
		for _, p := range paths {
			exists := slices.ContainsFunc(st.RateLimit.Rules, func(rule sites.RateRule) bool { return slices.Contains(rule.Paths, p) })
			if !exists {
				added = append(added, p)
			}
		}
		if len(added) > 0 {
			st.RateLimit.Rules = append(st.RateLimit.Rules, sites.RateRule{Paths: added, Methods: []string{"POST"}, Events: 30, Window: "1m"})
		}
	}
	st.Normalize()
}

// planPreset applies p to a copy of the configuration; errors are answered.
func (s *Server) planPreset(w http.ResponseWriter, r *http.Request, list []presets.ConfigPreset, p presets.ConfigPreset, ids []string) (presetPlan, bool) {
	pl := presetPlan{preset: p, global: s.loadGlobal()}
	cur, err := s.Sites.List()
	if err != nil {
		s.fail(w, r, err, 0)
		return pl, false
	}
	pl.sites = cur
	if pl.res, err = presets.Apply(list, p, pl.global, cur, ids); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeErr(w, status, "preset", errText(err))
		return pl, false
	}
	return pl, true
}

type fileChange struct {
	File string `json:"file"`
	Diff string `json:"diff"`
}

// previewFiles diffs every generated file between now and after.
func (s *Server) previewFiles(g sites.Global, cur []sites.Site, res presets.Result) []fileChange {
	opt := s.siteOptions()
	before := s.Sites.RenderFiles(opt, cur)
	optAfter := opt
	optAfter.Global = res.Global
	after := s.Sites.RenderFiles(optAfter, res.Sites)
	names := map[string]bool{}
	for k := range before {
		names[k] = true
	}
	for k := range after {
		names[k] = true
	}
	var files []string
	for k := range names {
		files = append(files, k)
	}
	sort.Strings(files)
	out := []fileChange{}
	for _, f := range files {
		if d := textdiff.Unified(filepath.Base(f), before[f], after[f]); d != "" {
			out = append(out, fileChange{File: f, Diff: d})
		}
	}
	return out
}

func (s *Server) handlePresetPreview(w http.ResponseWriter, r *http.Request) {
	if pl, ok := s.planFor(w, r); ok {
		s.previewPreset(w, r, pl)
	}
}

func (s *Server) previewPreset(w http.ResponseWriter, r *http.Request, pl presetPlan) {
	p, res, g, cur := pl.preset, pl.res, pl.global, pl.sites
	plugins, missing := s.presetPluginStates(p, s.moduleSet(r.Context()))
	out := map[string]any{
		"preset": p.ID, "globalChanged": res.GlobalChanged, "sites": nonNil(res.ChangedSites),
		"changes": s.previewFiles(g, cur, res), "plugins": plugins, "buildNeeded": missing,
	}
	var problems []string
	if err := res.Global.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	for _, site := range res.Sites {
		if err := site.Validate(); err != nil {
			problems = append(problems, site.ID+": "+err.Error())
		}
	}
	if problems != nil {
		out["problems"] = problems
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// appliedPreset is one application, enough to undo it.
type appliedPreset struct {
	ID     string    `json:"id"`
	Preset string    `json:"preset"`
	At     time.Time `json:"at"`
	Sites  []string  `json:"sites"`
	// GlobalBefore/After are set when the global options changed.
	GlobalBefore *sites.Global `json:"globalBefore,omitempty"`
	GlobalAfter  *sites.Global `json:"globalAfter,omitempty"`
	SitesBefore  []sites.Site  `json:"sitesBefore,omitempty"`
	SitesAfter   []sites.Site  `json:"sitesAfter,omitempty"`
	UndoneAt     time.Time     `json:"undoneAt,omitzero"`
}

func (s *Server) loadApplied() []appliedPreset {
	var out []appliedPreset
	if data, err := os.ReadFile(s.appliedFile()); err == nil {
		json.Unmarshal(data, &out)
	}
	return out
}

func (s *Server) saveApplied(list []appliedPreset) error {
	if len(list) > 100 {
		list = list[len(list)-100:]
	}
	data, _ := json.MarshalIndent(list, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.appliedFile()), 0o750); err != nil {
		return err
	}
	tmp := s.appliedFile() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.appliedFile())
}

// commitPresetConfig stores the global options (if changed) and replaces the
// given sites in one transaction; a failure restores the global options.
func (s *Server) commitPresetConfig(ctx context.Context, g *sites.Global, replace map[string]sites.Site, summary string) (bool, error) {
	s.globalWrite.Lock()
	defer s.globalWrite.Unlock()
	if _, err := s.globalState(); err != nil {
		return false, err
	}
	prev, _ := os.ReadFile(s.globalFile())
	if g != nil {
		data, _ := json.MarshalIndent(g, "", "  ")
		if err := s.writeGlobal(data); err != nil {
			return false, err
		}
	}
	s.Sites.SetOptions(s.siteOptions())
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var reloaded bool
	_, err := s.Sites.Transform(ctx, func(list []sites.Site) ([]sites.Site, error) {
		for i := range list {
			if x, ok := replace[list[i].ID]; ok {
				list[i] = x
			}
		}
		return list, nil
	}, s.siteCommit(&reloaded))
	if err != nil {
		if g != nil {
			_ = s.writeGlobal(prev)
			s.Sites.SetOptions(s.siteOptions())
		}
		return false, err
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "preset", OK: true, Summary: summary})
	if g != nil {
		s.recordGlobalChange(ctx, prev, *g)
	}
	return reloaded, nil
}

func (s *Server) handlePresetApply(w http.ResponseWriter, r *http.Request) {
	if pl, ok := s.planFor(w, r); ok {
		s.applyPreset(w, r, pl)
	}
}

func (s *Server) applyPreset(w http.ResponseWriter, r *http.Request, pl presetPlan) {
	p, res, g, cur := pl.preset, pl.res, pl.global, pl.sites
	if !res.GlobalChanged && len(res.ChangedSites) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"changed": false})
		return
	}
	if res.GlobalChanged {
		if err := res.Global.Validate(); err != nil {
			s.siteError(w, r, err)
			return
		}
	}
	rec := appliedPreset{ID: newAppliedID(), Preset: p.ID, At: time.Now().UTC(), Sites: nonNil(res.ChangedSites)}
	var newG *sites.Global
	if res.GlobalChanged {
		before, after := g, res.Global
		rec.GlobalBefore, rec.GlobalAfter, newG = &before, &after, &after
	}
	replace := map[string]sites.Site{}
	for _, id := range res.ChangedSites {
		for i, site := range res.Sites {
			if site.ID == id {
				replace[id] = site
				rec.SitesBefore = append(rec.SitesBefore, cur[i])
			}
		}
	}
	appliedMu.Lock()
	defer appliedMu.Unlock()
	reloaded, err := s.commitPresetConfig(r.Context(), newG, replace, "Preset "+p.ID+" angewendet")
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	// The stored "after" is what really landed (normalized, new UpdatedAt).
	now, _ := s.Sites.List()
	for _, site := range now {
		if _, ok := replace[site.ID]; ok {
			rec.SitesAfter = append(rec.SitesAfter, site)
		}
	}
	list := append(s.loadApplied(), rec)
	if err := s.saveApplied(list); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changed": true, "applied": rec.ID, "reloaded": reloaded, "sites": rec.Sites, "globalChanged": res.GlobalChanged})
}

func newAppliedID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func (s *Server) handlePresetsApplied(w http.ResponseWriter, r *http.Request) {
	list := s.loadApplied()
	type row struct {
		ID       string    `json:"id"`
		Preset   string    `json:"preset"`
		At       time.Time `json:"at"`
		Sites    []string  `json:"sites"`
		Global   bool      `json:"global"`
		UndoneAt time.Time `json:"undoneAt,omitzero"`
	}
	out := []row{}
	for i := len(list) - 1; i >= 0; i-- {
		a := list[i]
		out = append(out, row{a.ID, a.Preset, a.At, a.Sites, a.GlobalBefore != nil, a.UndoneAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": out})
}

// handlePresetUndo restores what an application changed. Something edited
// since then is not overwritten unless force is set.
func (s *Server) handlePresetUndo(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1"
	appliedMu.Lock()
	defer appliedMu.Unlock()
	list := s.loadApplied()
	idx := -1
	for i, a := range list {
		if a.ID == r.PathValue("id") {
			idx = i
		}
	}
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "Anwendung nicht gefunden")
		return
	}
	a := list[idx]
	if !a.UndoneAt.IsZero() {
		writeErr(w, http.StatusConflict, "already_undone", "Bereits rückgängig gemacht")
		return
	}
	var conflicts []string
	g := s.loadGlobal()
	if a.GlobalAfter != nil && !sameJSONValue(g, *a.GlobalAfter) {
		conflicts = append(conflicts, "globale Optionen wurden seitdem geändert")
	}
	cur, _ := s.Sites.List()
	byID := map[string]sites.Site{}
	for _, site := range cur {
		byID[site.ID] = site
	}
	after := map[string]sites.Site{}
	for _, site := range a.SitesAfter {
		after[site.ID] = site
	}
	replace := map[string]sites.Site{}
	for _, before := range a.SitesBefore {
		now, ok := byID[before.ID]
		if !ok {
			conflicts = append(conflicts, "Site "+before.ID+" gibt es nicht mehr")
			continue
		}
		if x, ok := after[before.ID]; ok && !sameJSONValue(now, x) {
			conflicts = append(conflicts, "Site "+before.ID+" wurde seitdem geändert")
		}
		replace[before.ID] = before
	}
	if len(conflicts) > 0 && !force {
		writeErr(w, http.StatusConflict, "changed_since", "Seit dem Anwenden geändert – mit force=1 trotzdem zurücksetzen", conflicts...)
		return
	}
	reloaded, err := s.commitPresetConfig(r.Context(), a.GlobalBefore, replace, "Preset "+a.Preset+" rückgängig gemacht")
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	list[idx].UndoneAt = time.Now().UTC()
	if err := s.saveApplied(list); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"undone": a.ID, "reloaded": reloaded})
}

func sameJSONValue(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
