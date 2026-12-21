package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"caddyevolved/internal/history"
	"caddyevolved/internal/sites"
	"caddyevolved/internal/textdiff"
)

// Change history per site and of the global options (G5).

const historyGlobal = "global"

func historySite(id string) string { return "site-" + id }

// recordSiteChanges is the sites manager's hook: it sees every change of the
// list, whoever made it.
func (s *Server) recordSiteChanges(ctx context.Context, prev, next []sites.Site) {
	old := map[string]sites.Site{}
	for _, x := range prev {
		old[x.ID] = x
	}
	actor := history.Actor(ctx)
	note := func(id, action string, before, data any) {
		if err := s.History.Record(historySite(id), actor, action, before, data); err != nil {
			fmt.Fprintf(os.Stderr, "caddyevolved: Verlauf %s: %v\n", id, err)
		}
	}
	for _, x := range next {
		p, ok := old[x.ID]
		delete(old, x.ID)
		switch {
		case !ok:
			note(x.ID, history.Created, nil, x)
		case settingsJSON(p) != settingsJSON(x):
			note(x.ID, history.Changed, p, x)
		}
	}
	for id, p := range old {
		note(id, history.Deleted, nil, p)
	}
}

func (s *Server) recordGlobalChange(ctx context.Context, prev []byte, g sites.Global) {
	var before sites.Global // no file yet: the defaults
	if prev != nil {
		_ = json.Unmarshal(prev, &before)
	}
	before.Normalize()
	if sameJSONValue(before, g) {
		return
	}
	if err := s.History.Record(historyGlobal, history.Actor(ctx), history.Changed, before, g); err != nil {
		fmt.Fprintf(os.Stderr, "caddyevolved: Verlauf der globalen Optionen: %v\n", err)
	}
}

// settingsJSON is what a person compares: without the save time.
func settingsJSON(site sites.Site) string {
	site.UpdatedAt = time.Time{}
	return indentJSON(site)
}

func indentJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data) + "\n"
}

type historyRow struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	// Current marks the version that equals the settings in use.
	Current bool `json:"current,omitempty"`
}

func (s *Server) historyKey(r *http.Request) string {
	if id := r.PathValue("id"); id != "" {
		return historySite(id)
	}
	return historyGlobal
}

func (s *Server) historyErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, history.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", errText(err))
		return
	}
	s.fail(w, r, err, 0)
}

// comparable renders a stored version (or the current state for nil data)
// as settings text and as the caddy file(s) it produces.
func (s *Server) historyTexts(key string, data json.RawMessage) (settings string, files map[string]string, err error) {
	if key == historyGlobal {
		var g sites.Global
		if data == nil {
			g = s.loadGlobal()
		} else if err := json.Unmarshal(data, &g); err != nil {
			return "", nil, err
		}
		g.Normalize()
		opt := s.Sites.Options()
		opt.Global = g
		return indentJSON(g), s.Sites.RenderFiles(opt, nil), nil
	}
	var site sites.Site
	if data == nil {
		site, err = s.Sites.Get(key[len("site-"):])
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, nil
		}
		if err != nil {
			return "", nil, err
		}
	} else if err := json.Unmarshal(data, &site); err != nil {
		return "", nil, err
	}
	return settingsJSON(site), map[string]string{site.ID + ".caddy": s.Sites.PreviewFor(site)}, nil
}

func (s *Server) handleHistoryList(w http.ResponseWriter, r *http.Request) {
	key := s.historyKey(r)
	list, err := s.History.List(key)
	if err != nil {
		s.historyErr(w, r, err)
		return
	}
	now, _, _ := s.historyTexts(key, nil)
	rows := make([]historyRow, 0, len(list))
	marked := now == ""
	for _, v := range list {
		row := historyRow{ID: v.ID, At: v.At, Actor: v.Actor, Action: v.Action}
		if !marked && v.Action != history.Deleted {
			if txt, _, err := s.historyTexts(key, v.Data); err == nil && txt == now {
				row.Current, marked = true, true
			}
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": rows, "keep": history.Keep})
}

// handleHistoryGet shows a version: what it changed (against=prev, default)
// or what restoring it would change now (against=now).
func (s *Server) handleHistoryGet(w http.ResponseWriter, r *http.Request) {
	key := s.historyKey(r)
	v, prev, err := s.History.Get(key, r.PathValue("version"))
	if err != nil {
		s.historyErr(w, r, err)
		return
	}
	to, toFiles, err := s.historyTexts(key, v.Data)
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	var from string
	fromFiles := map[string]string{}
	switch {
	case r.URL.Query().Get("against") == "now":
		from, fromFiles, err = s.historyTexts(key, nil)
	case v.Action == history.Deleted:
		from, fromFiles, to, toFiles = to, toFiles, "", map[string]string{}
	case prev != nil && prev.Action != history.Deleted:
		from, fromFiles, err = s.historyTexts(key, prev.Data)
	}
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	type change struct {
		File string `json:"file"`
		Diff string `json:"diff"`
	}
	changes := []change{}
	add := func(name, a, b string) {
		if a != b {
			changes = append(changes, change{name, textdiff.Unified(name, a, b)})
		}
	}
	add("settings.json", from, to)
	names := map[string]bool{}
	for _, m := range []map[string]string{fromFiles, toFiles} {
		for n := range m {
			if !names[n] {
				names[n] = true
				add(filepath.Base(n), fromFiles[n], toFiles[n])
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": v.ID, "at": v.At, "actor": v.Actor, "action": v.Action, "changes": changes})
}

// handleHistoryRestore saves an old version again, through the same checks
// as any other change; the restore becomes a new version itself.
func (s *Server) handleHistoryRestore(w http.ResponseWriter, r *http.Request) {
	key := s.historyKey(r)
	v, _, err := s.History.Get(key, r.PathValue("version"))
	if err != nil {
		s.historyErr(w, r, err)
		return
	}
	ctx := history.WithActor(r.Context(), history.Actor(r.Context())+" (↩ "+v.At.Local().Format("2006-01-02 15:04")+")")
	var reloaded bool
	if key == historyGlobal {
		var g sites.Global
		if err := json.Unmarshal(v.Data, &g); err != nil {
			s.fail(w, r, err, 0)
			return
		}
		if reloaded, err = s.saveGlobal(ctx, g, "Globale Optionen auf Version "+v.ID+" zurückgesetzt"); err != nil {
			s.siteError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"restored": v.ID, "reloaded": reloaded})
		return
	}
	var site sites.Site
	if err := json.Unmarshal(v.Data, &site); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	_, getErr := s.Sites.Get(site.ID)
	saved, err := s.Sites.Upsert(ctx, site, errors.Is(getErr, os.ErrNotExist), s.siteCommit(&reloaded))
	s.recordSite(saved.ID, site.ID, "auf Version "+v.ID+" zurückgesetzt", err)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"restored": v.ID, "site": saved, "reloaded": reloaded, "dns": s.syncCloudflare(ctx, saved)})
}

// handleHistoryDeleted lists deleted sites that can be brought back.
func (s *Server) handleHistoryDeleted(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID      string    `json:"id"`
		Domains []string  `json:"domains"`
		Version string    `json:"version"`
		At      time.Time `json:"at"`
		Actor   string    `json:"actor"`
	}
	rows := []row{}
	for _, v := range s.History.Deleted("site-") {
		var site sites.Site
		if json.Unmarshal(v.Data, &site) == nil {
			rows = append(rows, row{site.ID, site.Domains, v.ID, v.At, v.Actor})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": rows})
}

// saveGlobal checks and applies options the way the settings form does.
func (s *Server) saveGlobal(ctx context.Context, g sites.Global, summary string) (bool, error) {
	g.Normalize()
	if err := g.Validate(); err != nil {
		return false, err
	}
	if err := s.ensureProxyRanges(ctx, g, false); err != nil {
		return false, &sites.ValidationError{Problems: []string{"Adressliste nicht geladen: " + err.Error()}}
	}
	if missing := s.missingCredentials(g); len(missing) > 0 {
		return false, &sites.ValidationError{Problems: missing}
	}
	return s.applyGlobal(ctx, g, summary)
}

