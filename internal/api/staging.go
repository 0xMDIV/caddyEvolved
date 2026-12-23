package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"

	"caddyevolved/internal/sites"
)

// Try a change first (I6): the new version runs beside the live site under
// a test address until it is taken over or thrown away.

var errStagingOutdated = errors.New("Die Site wurde seit dem Test geändert – beim Übernehmen gehen diese Änderungen verloren")

func (s *Server) handleStagingSave(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Site   sites.Site `json:"site"`
		Host   string     `json:"host"`
		Public bool       `json:"public"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	live, err := s.Sites.Get(id)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	in.Site.ID, in.Site.Staging = id, nil
	in.Site.Normalize()
	if err := in.Site.Validate(); err != nil || live.Staging != nil {
		if err == nil {
			err = &sites.ValidationError{Problems: []string{"Eine Testversion lässt sich nicht noch einmal testen"}}
		}
		s.siteError(w, r, err)
		return
	}
	copyID := sites.StagingID(id)
	old, err := s.Sites.Get(copyID)
	create := err != nil
	if !create && (old.Staging == nil || old.Staging.Of != id) {
		s.siteError(w, r, &sites.ValidationError{Problems: []string{"Site " + copyID + " gibt es schon"}})
		return
	}
	var reloaded bool
	saved, err := s.Sites.Upsert(r.Context(), sites.Stage(in.Site, in.Host, in.Public, live.UpdatedAt), create, s.siteCommit(&reloaded))
	s.recordSite(copyID, copyID, "zum Testen bereit", err)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": saved, "reloaded": reloaded})
}

func (s *Server) handleStagingApply(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
			return
		}
	}
	site, reloaded, err := s.applyStaging(r.Context(), id, in.Force)
	if errors.Is(err, errStagingOutdated) {
		writeErr(w, http.StatusConflict, "staging_outdated", errText(err))
		return
	}
	s.recordSite(id, id, "aus der Testversion übernommen", err)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": site, "reloaded": reloaded, "dns": s.syncCloudflare(r.Context(), site)})
}

// applyStaging swaps the live site for the tested version and removes the
// copy in one transaction.
func (s *Server) applyStaging(ctx context.Context, id string, force bool) (sites.Site, bool, error) {
	var reloaded bool
	next, err := s.Sites.Transform(ctx, func(list []sites.Site) ([]sites.Site, error) {
		i := slices.IndexFunc(list, func(x sites.Site) bool { return x.ID == id })
		j := slices.IndexFunc(list, func(x sites.Site) bool { return x.Staging != nil && x.Staging.Of == id })
		if i < 0 || j < 0 || list[j].Staging.Final == nil {
			return nil, fmt.Errorf("Testversion von %q: %w", id, os.ErrNotExist)
		}
		if !force && !list[i].UpdatedAt.Equal(list[j].Staging.Base) {
			return nil, errStagingOutdated
		}
		final := *list[j].Staging.Final
		// Whether the site is on is switched in the list, not tested.
		final.ID, final.Enabled, final.UpdatedAt = id, list[i].Enabled, list[i].UpdatedAt
		list[i] = final
		return slices.Delete(list, j, j+1), nil
	}, s.siteCommit(&reloaded))
	for _, x := range next {
		if x.ID == id {
			return x, reloaded, err
		}
	}
	return sites.Site{}, reloaded, err
}

func (s *Server) handleStagingDiscard(w http.ResponseWriter, r *http.Request) {
	copyID := sites.StagingID(r.PathValue("id"))
	if x, err := s.Sites.Get(copyID); err != nil || x.Staging == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Keine Testversion vorhanden")
		return
	}
	var reloaded bool
	err := s.Sites.Delete(r.Context(), copyID, s.siteCommit(&reloaded))
	s.recordSite(copyID, copyID, "verworfen", err)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reloaded": reloaded})
}
