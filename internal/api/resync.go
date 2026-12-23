package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"caddyevolved/internal/events"
	"caddyevolved/internal/sites"
)

// ---- global.json ---------------------------------------------------------------

// globalState returns the stored options. A file that exists but cannot be
// read or parsed never counts as "no options" (that would switch the
// firewall off): the last good options stay in use, and without any the
// error keeps every change of the configuration from being applied.
func (s *Server) globalState() (sites.Global, error) {
	var g sites.Global
	data, err := os.ReadFile(s.globalFile())
	missing := errors.Is(err, os.ErrNotExist)
	if err == nil {
		err = json.Unmarshal(data, &g)
	}
	s.globalMu.Lock()
	defer s.globalMu.Unlock()
	if err != nil && !missing {
		if s.globalGood != nil {
			_ = json.Unmarshal(s.globalGood, &g)
			g.Normalize()
			return g, nil
		}
		g = sites.Global{}
		g.Normalize()
		return g, fmt.Errorf("%s ist beschädigt – Datei reparieren, löschen oder ein Backup einspielen: %w", s.globalFile(), err)
	}
	s.globalGood = data
	if missing {
		s.globalGood, g = nil, sites.Global{}
	}
	g.Normalize()
	return g, nil
}

// writeGlobal replaces the file in one step; nil removes it.
func (s *Server) writeGlobal(data []byte) error {
	if data == nil {
		if err := os.Remove(s.globalFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	tmp := s.globalFile() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, s.globalFile())
}

// ---- rewriting the sites -------------------------------------------------------

// resyncSites re-renders everything after a change outside the site list,
// e.g. a new binary with other modules, a ban or a revoked guest. When caddy
// refuses, retryResync tries again: what caused it is stored already.
func (s *Server) resyncSites(ctx context.Context, summary string) error {
	s.Sites.SetOptions(s.siteOptions())
	if !s.Sites.NeedsSync() {
		s.resyncOpen.Store(false)
		return nil
	}
	var reloaded bool
	err := s.Sites.Sync(ctx, s.siteCommit(&reloaded))
	// One event per problem, not one per attempt.
	if again := s.resyncOpen.Swap(err != nil); err == nil || !again {
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "sites-sync", OK: err == nil, Summary: summary, Error: errText(err)})
	}
	return err
}

// retryResync repeats a rewrite that failed.
func (s *Server) retryResync(ctx context.Context) {
	if !s.resyncOpen.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	_ = s.resyncSites(ctx, "Offene Änderungen nachgeholt")
}

func (s *Server) resyncLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.retryResync(ctx)
		}
	}
}

// resyncFailed answers a request whose change is stored but not yet live.
func resyncFailed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	writeErr(w, http.StatusBadGateway, "not_applied", "Gespeichert, aber noch nicht wirksam: caddy hat die Konfiguration nicht übernommen. caddyEvolved versucht es jede Minute erneut.", errText(err))
	return true
}
