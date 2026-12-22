package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/analytics"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/events"
	"caddyevolved/internal/hooks"
)

// Webhooks and the live event stream (J2).

type hubState struct {
	mu     sync.Mutex
	hooks  []hooks.Hook
	loaded bool
	alarms map[string]bool // last state by kind and subject
	blocks blockCount
	open   atomic.Int32 // live streams
}

type blockCount struct {
	total               int
	reasons, ips, sites map[string]int
}

func (s *Server) webhookFile() string { return filepath.Join(s.Paths.Etc, "webhooks.json") }

func (s *Server) startHub() {
	host, _ := os.Hostname()
	s.hub = hooks.New(host, s.webhooks)
	s.hub.Failed = func(h hooks.Hook, e hooks.Event, err error) {
		s.Events.Record(events.Event{Kind: events.KindBackground, Step: "webhook", OK: false, Summary: "Webhook " + h.ID + ": Ereignis " + e.Type + " nicht zugestellt", Error: errText(err)})
	}
	if s.Events != nil {
		s.Events.OnRecord = func(e events.Event) {
			if id, ok := e.Meta["site"].(string); ok && e.Kind == events.KindProxy && e.OK {
				s.hub.Publish(hooks.TypeSite, e.Summary, map[string]any{"site": id})
			}
		}
	}
}

func (s *Server) webhooks() []hooks.Hook {
	st := &s.hubState
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.loaded {
		if data, err := os.ReadFile(s.webhookFile()); err == nil {
			_ = json.Unmarshal(data, &st.hooks)
		}
		st.loaded = true
	}
	return slices.Clone(st.hooks)
}

// publishAlarm passes a state on when it changed.
func (s *Server) publishAlarm(kind, subject string, ok bool, summary, detail string) {
	if s.hub == nil || kind == AlarmAgent {
		return // agent runs have their own event
	}
	st := &s.hubState
	st.mu.Lock()
	if st.alarms == nil {
		st.alarms = map[string]bool{}
	}
	key := kind + "|" + subject
	was, known := st.alarms[key]
	if known && was == ok || !known && ok {
		st.mu.Unlock()
		return
	}
	if ok {
		delete(st.alarms, key)
	} else {
		st.alarms[key] = false
	}
	st.mu.Unlock()
	typ, data := hooks.TypeAlarm, map[string]any{"kind": kind, "subject": subject, "ok": ok, "detail": detail}
	switch kind {
	case AlarmBackend:
		typ, data = map[bool]string{true: hooks.TypeBackendUp, false: hooks.TypeBackendDown}[ok], map[string]any{"site": subject, "detail": detail}
	case AlarmAttack:
		typ, data = map[bool]string{true: hooks.TypeAttackEnd, false: hooks.TypeAttackStart}[ok], map[string]any{"detail": detail}
	}
	s.hub.Publish(typ, summary, data)
}

func (s *Server) publishBan(b autoban.Ban) {
	data := map[string]any{"ip": b.IP, "reason": b.Reason, "detail": b.Detail, "site": b.Host}
	if !b.Until.IsZero() {
		data["until"] = b.Until
	}
	s.hub.Publish(hooks.TypeBan, b.IP+" gesperrt ("+b.Reason+")", data)
}

// streamObserve sees every handled request.
func (s *Server) streamObserve(e accesslog.Entry) {
	if time.Since(e.TS) > 2*time.Minute {
		return // an old log is read again
	}
	reason := analytics.BlockReason(e.Block, e.Status)
	if s.hub.Listening(hooks.TypeRequest) {
		country := e.Country
		if country == "" {
			country = s.countryOf(e.IP)
		}
		s.hub.Publish(hooks.TypeRequest, "", map[string]any{"ip": e.IP, "country": country, "site": e.Host, "method": e.Method, "status": e.Status, "block": reason})
	}
	if reason == "" {
		return
	}
	st := &s.hubState
	st.mu.Lock()
	defer st.mu.Unlock()
	b := &st.blocks
	if b.reasons == nil {
		b.reasons, b.ips, b.sites = map[string]int{}, map[string]int{}, map[string]int{}
	}
	b.total++
	for _, x := range []struct {
		m map[string]int
		k string
	}{{b.reasons, reason}, {b.ips, e.IP}, {b.sites, e.Host}} {
		if _, ok := x.m[x.k]; ok || len(x.m) < 10000 {
			x.m[x.k]++
		}
	}
}

type counted struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func topCounts(m map[string]int, n int) []counted {
	out := []counted{}
	for _, k := range slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Or(m[b]-m[a], strings.Compare(a, b)) }) {
		if len(out) == n {
			break
		}
		out = append(out, counted{k, m[k]})
	}
	return out
}

func (s *Server) flushBlocks() {
	s.hubState.mu.Lock()
	b := s.hubState.blocks
	s.hubState.blocks = blockCount{}
	s.hubState.mu.Unlock()
	if b.total > 0 {
		s.hub.Publish(hooks.TypeBlock, fmt.Sprintf("%d Anfragen abgewehrt", b.total),
			map[string]any{"count": b.total, "reasons": topCounts(b.reasons, 20), "ips": topCounts(b.ips, 20), "sites": topCounts(b.sites, 20)})
	}
}

func (s *Server) blockLoop(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.flushBlocks()
		}
	}
}

// handleStream sends events live until the client leaves, at most an hour:
// then a revoked token or an ended login counts again.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	all := append(slices.Clone(hooks.Types), hooks.TypeRequest)
	types := slices.Clone(hooks.Types)
	if q := r.URL.Query().Get("types"); q != "" {
		types = strings.Split(q, ",")
	}
	for _, t := range types {
		if !slices.Contains(all, t) {
			writeErr(w, http.StatusBadRequest, "bad_request", "Unbekanntes Ereignis "+t)
			return
		}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "no_stream", "Streaming wird vom Server nicht unterstützt")
		return
	}
	defer s.hubState.open.Add(-1)
	if s.hubState.open.Add(1) > 50 {
		writeErr(w, http.StatusTooManyRequests, "too_many_streams", "Zu viele offene Live-Verbindungen")
		return
	}
	ch, cancel := s.hub.Subscribe(types, 512)
	defer cancel()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	io.WriteString(w, "retry: 3000\n\n")
	flusher.Flush()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	end := time.After(time.Hour)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-end:
			return
		case <-keepalive.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
		case e := <-ch:
			data, err := json.Marshal(e)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\nid: %s\ndata: %s\n\n", e.Type, e.ID, data); err != nil {
				return
			}
		}
		flusher.Flush()
	}
}

func (s *Server) writeWebhooks(w http.ResponseWriter, fresh map[string]string) {
	type view struct {
		hooks.Hook
		HasSecret bool         `json:"hasSecret"`
		Status    hooks.Status `json:"status"`
	}
	out := []view{}
	for _, h := range s.webhooks() {
		v := view{h, h.Secret != "", s.hub.Status(h.ID)}
		v.Secret = ""
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"hooks": out, "types": hooks.Types, "newSecrets": fresh})
}

func (s *Server) handleWebhooks(w http.ResponseWriter, r *http.Request) { s.writeWebhooks(w, nil) }

func (s *Server) handleWebhooksSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hooks []hooks.Hook `json:"hooks"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	old := s.webhooks()
	fresh, seen := map[string]string{}, map[string]bool{}
	var problems []error
	if len(in.Hooks) > 20 {
		problems = append(problems, errors.New("höchstens 20 Webhooks"))
	}
	for i := range in.Hooks {
		h := &in.Hooks[i]
		h.ID, h.URL, h.Secret = strings.TrimSpace(h.ID), strings.TrimSpace(h.URL), strings.TrimSpace(h.Secret)
		if h.Secret == "" {
			if j := slices.IndexFunc(old, func(o hooks.Hook) bool { return o.ID == h.ID }); j >= 0 {
				h.Secret = old[j].Secret
			} else {
				h.Secret = hooks.NewSecret()
				fresh[h.ID] = h.Secret
			}
		}
		if err := h.Validate(); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", h.ID, err))
		}
		if seen[h.ID] {
			problems = append(problems, fmt.Errorf("%s: gibt es doppelt", h.ID))
		}
		seen[h.ID] = true
	}
	if len(problems) > 0 {
		writeErr(w, http.StatusBadRequest, "bad_settings", errText(errors.Join(problems...)))
		return
	}
	if err := writeFileAtomic(s.webhookFile(), in.Hooks); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	s.hubState.mu.Lock()
	s.hubState.hooks, s.hubState.loaded = in.Hooks, true
	s.hubState.mu.Unlock()
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "webhook", OK: true, Summary: fmt.Sprintf("Webhooks gespeichert (%d)", len(in.Hooks))})
	s.writeWebhooks(w, fresh)
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	list := s.webhooks()
	i := slices.IndexFunc(list, func(h hooks.Hook) bool { return h.ID == r.PathValue("id") })
	if i < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "Diesen Webhook gibt es nicht")
		return
	}
	if err := s.hub.Test(r.Context(), list[i]); err != nil {
		writeErr(w, http.StatusBadGateway, "webhook_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
