package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/config"
	"caddyevolved/internal/events"
	"caddyevolved/internal/presets"
	"caddyevolved/internal/probe"
	"caddyevolved/internal/sites"
)

func cloudflareOrigin(site sites.Site) bool {
	if site.Cloudflare != nil {
		return site.Cloudflare.Proxied
	}
	return site.EdgeOnly != nil && site.EdgeOnly.Enabled && slices.Contains(site.EdgeOnly.Providers, "cloudflare")
}

func diagnosticPatch(st sites.Site, code string, ready bool) string {
	if !st.Enabled || st.Mode == sites.ModeRaw || st.Staging != nil {
		return ""
	}
	switch code {
	case "missingDNS", "certificate", "handshake":
		if ready && st.TLS == sites.TLSAuto && cloudflareOrigin(st) {
			return `{"tls":"dns","dnsProvider":"cloudflare"}`
		}
	case "unverified":
		if st.UpstreamTLS && st.UpstreamInsecure {
			return `{"upstreamInsecure":false}`
		}
	}
	return ""
}

// Only server-defined repairs are executable. AI advice is never parsed.
func (s *Server) handleDiagnosticRepair(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Code     string `json:"code"`
		Confirm  string `json:"confirm"`
		Rollback bool   `json:"rollback"`
	}
	if decode(r, &in) != nil {
		writeErr(w, 400, "bad_request", "Missing issue")
		return
	}
	id := r.PathValue("id")
	site, err := s.Sites.Get(id)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	d, err := s.readDiagnostics()
	if err != nil || !slices.ContainsFunc(d.Issues, func(i diagnosticIssue) bool { return i.Site == id && i.Code == in.Code }) {
		writeErr(w, 409, "changed_since", "Run diagnostics again")
		return
	}
	state, _ := config.LoadState(s.Paths.StateFile)
	patch := s.availableDiagnosticPatch(r.Context(), site, in.Code, state)
	if patch == "" {
		writeErr(w, 409, "no_repair", "Check DNS provider credentials, Cloudflare proxy and site settings")
		return
	}
	p := presets.ConfigPreset{ID: "repair-" + in.Code, Site: json.RawMessage(patch)}
	pl, ok := s.planPreset(w, r, nil, p, []string{id})
	if !ok {
		return
	}
	changes := s.previewFiles(pl.global, pl.sites, pl.res)
	b, err := json.Marshal([]any{pl.sites, pl.global, changes, in.Code, id})
	if err != nil {
		writeErr(w, 500, "preview", "Cannot prepare preview")
		return
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(b))
	if in.Confirm == "" {
		writeJSON(w, 200, map[string]any{"changes": changes, "confirm": fingerprint})
		return
	}
	if fingerprint != in.Confirm || len(changes) == 0 {
		writeErr(w, 409, "changed_since", "Configuration changed, preview again")
		return
	}
	var next sites.Site
	for _, st := range pl.res.Sites {
		if st.ID == id {
			next = st
		}
	}
	if next.ID == "" || len(pl.res.ChangedSites) != 1 {
		writeErr(w, 409, "changed_since", "Preview again")
		return
	}
	env := probe.Env{HTTPPort: state.HTTPPort, HTTPSPort: state.HTTPSPort}
	if env.HTTPPort == 0 {
		env.HTTPPort = 80
	}
	if env.HTTPSPort == 0 {
		env.HTTPSPort = 443
	}
	baseline := map[string]bool{}
	if in.Rollback {
		for _, dom := range site.Domains {
			if host, ok := probe.Host(dom); ok && repairHealthy(r.Context(), site, host, env) {
				baseline[host] = true
			}
		}
	}
	if err := r.Context().Err(); err != nil {
		return
	}
	rec, err := s.commitDiagnosticRepair(r.Context(), site, next, p.ID)
	if err != nil {
		s.siteError(w, r, err)
		return
	}
	// Complete the bounded recovery check even if the browser disconnects.
	if len(baseline) > 0 {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 75*time.Second)
		defer cancel()
		if repairRegressed(ctx, func() bool {
			for host := range baseline {
				if !repairHealthy(ctx, next, host, env) {
					return false
				}
			}
			return true
		}, 5*time.Second) {
			restore, c := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
			defer c()
			_, err := s.commitDiagnosticRepair(restore, rec.SitesAfter[0], site, "rollback-"+p.ID)
			if err != nil {
				s.siteError(w, r, err)
				return
			}
			writeJSON(w, 200, map[string]any{"rolledBack": true})
			return
		}
	}
	writeJSON(w, 200, map[string]any{"applied": rec.ID})
}

func (s *Server) availableDiagnosticPatch(ctx context.Context, site sites.Site, code string, state config.State) string {
	patch := diagnosticPatch(site, code, true)
	if patch == "" || code == "unverified" {
		return patch
	}
	for _, p := range s.pluginStates(ctx, state) {
		if p.ID == "cloudflare" && p.Detected && p.Complete && credentialsSet(p) {
			return patch
		}
	}
	return ""
}

func repairHealthy(ctx context.Context, st sites.Site, host string, env probe.Env) bool {
	path, ok := diagnosticPath(st.HealthURI)
	if !ok {
		return false
	}
	a, err := probe.LocalPath(ctx, st, host, env, path)
	return diagnosticCode(a, err, st) == "" && a.Code >= 200
}

func repairRegressed(ctx context.Context, healthy func() bool, delay time.Duration) bool {
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(delay):
			}
		}
		if healthy() || ctx.Err() != nil {
			return false
		}
	}
	return true
}

func (s *Server) commitDiagnosticRepair(ctx context.Context, before, after sites.Site, name string) (appliedPreset, error) {
	appliedMu.Lock()
	defer appliedMu.Unlock()
	s.globalWrite.Lock()
	defer s.globalWrite.Unlock()
	rec := appliedPreset{ID: newAppliedID(), Preset: name, At: time.Now().UTC(), Sites: []string{before.ID}, SitesBefore: []sites.Site{before}}
	if err := os.MkdirAll(filepath.Dir(s.appliedFile()), 0750); err != nil {
		return rec, err
	}
	snapshot := filepath.Join(filepath.Dir(s.appliedFile()), "pending-"+rec.ID+".json")
	after.UpdatedAt = time.Now().UTC()
	after.Normalize()
	rec.SitesAfter = []sites.Site{after}
	data, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	if err := os.WriteFile(snapshot, data, 0600); err != nil {
		return rec, err
	}
	var reloaded bool
	rec.SitesAfter = nil
	updated, err := s.Sites.Transform(ctx, func(list []sites.Site) ([]sites.Site, error) {
		for i, st := range list {
			if st.ID == before.ID && sameJSONValue(st, before) {
				list[i] = after
				return list, nil
			}
		}
		return nil, fmt.Errorf("site changed, repeat preview")
	}, s.siteCommit(&reloaded))
	if err != nil {
		_ = os.Remove(snapshot)
		return rec, err
	}
	for _, st := range updated {
		if st.ID == before.ID {
			rec.SitesAfter = []sites.Site{st}
		}
	}
	if len(rec.SitesAfter) != 1 {
		return rec, fmt.Errorf("missing repair result")
	}
	if err := s.recordRepair(rec); err != nil {
		return rec, err
	}
	_ = os.Remove(snapshot)
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "diagnostics", OK: true, Summary: name + " " + before.ID})
	return rec, nil
}

// Caller holds appliedMu. Never replace unreadable history with a single entry.
func (s *Server) recordRepair(rec appliedPreset) error {
	var history []appliedPreset
	data, err := os.ReadFile(s.appliedFile())
	if err == nil {
		if err := json.Unmarshal(data, &history); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if slices.ContainsFunc(history, func(p appliedPreset) bool { return p.ID == rec.ID }) {
		return nil
	}
	return s.saveApplied(append(history, rec))
}

// Reconcile history only. Startup must never replay a change or overwrite a later edit.
func (s *Server) recoverRepairs() {
	appliedMu.Lock()
	defer appliedMu.Unlock()
	dir := filepath.Dir(s.appliedFile())
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	unresolved := err != nil
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "pending-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		var rec appliedPreset
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &rec) != nil || rec.ID == "" || name != "pending-"+rec.ID+".json" ||
			len(rec.Sites) != 1 || len(rec.SitesBefore) != 1 || len(rec.SitesAfter) != 1 ||
			rec.SitesBefore[0].ID != rec.Sites[0] || rec.SitesAfter[0].ID != rec.Sites[0] ||
			rec.GlobalBefore != nil || rec.GlobalAfter != nil {
			unresolved = true
			continue
		}
		current, err := s.Sites.Get(rec.Sites[0])
		if err != nil || (!sameJSONValue(current, rec.SitesBefore[0]) &&
			(!sameJSONValue(current, rec.SitesAfter[0]) || s.recordRepair(rec) != nil)) {
			unresolved = true
			continue
		}
		if os.Remove(path) != nil {
			unresolved = true
		}
	}
	if unresolved {
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "diagnostics", Summary: "Pending repair history requires manual review"})
	}
}
