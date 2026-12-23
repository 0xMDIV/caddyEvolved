package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"caddyevolved/internal/sites"
)

// Maintenance mode of a site (I3): on/off with one call, and off by itself
// at the planned end.

type maintenanceRequest struct {
	Enabled  bool       `json:"enabled"`
	Text     *string    `json:"text"`
	Until    *time.Time `json:"until"`
	Minutes  *int       `json:"minutes"` // instead of until, from now
	NoBypass *bool      `json:"noBypass"`
	Auto     *bool      `json:"auto"`
}

func (s *Server) handleSiteMaintenance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req maintenanceRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if req.Minutes != nil && (*req.Minutes < 0 || *req.Minutes > 366*24*60) {
		writeErr(w, http.StatusBadRequest, "bad_request", "minutes: 0 bis 527040")
		return
	}
	site, reloaded, err := s.setMaintenance(r.Context(), id, req)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": site, "reloaded": reloaded})
}

func (s *Server) setMaintenance(ctx context.Context, id string, req maintenanceRequest) (sites.Site, bool, error) {
	now := time.Now()
	return s.changeMaintenance(ctx, id, func(m *sites.Maintenance) {
		m.Enabled = req.Enabled
		if req.Text != nil {
			m.Text = *req.Text
		}
		if req.NoBypass != nil {
			m.NoBypass = *req.NoBypass
		}
		if req.Auto != nil {
			m.Auto = *req.Auto
		}
		switch {
		case req.Until != nil:
			m.Until = *req.Until
		case req.Minutes != nil && *req.Minutes > 0:
			m.Until = now.Add(time.Duration(*req.Minutes) * time.Minute)
		case req.Minutes != nil || !req.Enabled:
			m.Until = time.Time{}
		}
		if m.Due(now) {
			m.Until = time.Time{} // an end in the past would switch it off at once
		}
	})
}

func (s *Server) changeMaintenance(ctx context.Context, id string, fn func(*sites.Maintenance)) (sites.Site, bool, error) {
	var reloaded bool
	var out sites.Site
	next, err := s.Sites.Transform(ctx, func(list []sites.Site) ([]sites.Site, error) {
		for i := range list {
			if list[i].ID == id {
				var m sites.Maintenance
				if list[i].Maintenance != nil {
					m = *list[i].Maintenance
				}
				fn(&m)
				list[i].Maintenance = &m
				return list, nil
			}
		}
		return nil, fmt.Errorf("Site %q: %w", id, os.ErrNotExist)
	}, s.siteCommit(&reloaded))
	for _, x := range next {
		if x.ID == id {
			out = x
		}
	}
	verb := "Wartungsmodus aus"
	if out.Maintenance != nil && out.Maintenance.Enabled {
		verb = "Wartungsmodus an"
	}
	if err != nil {
		verb = "Wartungsmodus nicht geändert"
	}
	s.recordSite(id, id, verb, err)
	return out, reloaded, err
}

// endMaintenance switches off every site whose planned end has passed.
func (s *Server) endMaintenance(ctx context.Context, now time.Time) {
	s.retryMaintenance(ctx, now, nil)
}

func (s *Server) retryMaintenance(ctx context.Context, now time.Time, retry map[string]time.Time) {
	list, err := s.Sites.List()
	if err != nil {
		return
	}
	for _, x := range list {
		if !x.Maintenance.Due(now) {
			delete(retry, x.ID)
			continue
		}
		if now.Before(retry[x.ID]) {
			continue
		}
		delete(retry, x.ID)

		if _, _, err := s.changeMaintenance(ctx, x.ID, func(m *sites.Maintenance) {
			if m.Due(now) {
				m.Enabled, m.Until = false, time.Time{}
			}
		}); err != nil {
			if retry != nil {
				retry[x.ID] = now.Add(5 * time.Minute)
			}
		}
	}
}

func (s *Server) maintenanceLoop(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	retry := map[string]time.Time{}
	for {
		s.retryMaintenance(ctx, time.Now(), retry)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
