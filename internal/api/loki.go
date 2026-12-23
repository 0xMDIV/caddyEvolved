package api

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/events"
)

// Loki push (D14, optional): the access log goes to Loki in batches. Labels
// stay few (job, host, block, status class) – the visitor IP is in the line,
// never a label, so the index does not explode.

// LokiSettings live in /etc/caddyevolved/observability.json (0600).
type LokiSettings struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`            // base, e.g. http://192.168.10.5:3100
	User    string `json:"user,omitempty"` // basic auth (Grafana Cloud); else bearer
	Token   string `json:"token,omitempty"`
	Tenant  string `json:"tenant,omitempty"`
	// TokenSet is the read view of Token.
	TokenSet bool `json:"tokenSet,omitempty"`
}

type observability struct {
	Loki LokiSettings `json:"loki"`
}

func (s *Server) observabilityFile() string { return filepath.Join(s.Paths.Etc, "observability.json") }

func (s *Server) loadObservability() observability {
	var o observability
	if data, err := os.ReadFile(s.observabilityFile()); err == nil {
		_ = json.Unmarshal(data, &o)
	}
	return o
}

func (l LokiSettings) validate() error {
	if !l.Enabled {
		return nil
	}
	u, err := url.Parse(l.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("Loki: Adresse wie http://192.168.10.5:3100")
	}
	if strings.ContainsAny(l.User+l.Token+l.Tenant, "\r\n") {
		return fmt.Errorf("Loki: Zugangsdaten ungültig")
	}
	return nil
}

type lokiPusher struct {
	mu      sync.Mutex
	buf     []accesslog.Entry
	dropped int
	lastErr string
	lastOK  time.Time
	client  *http.Client
}

const lokiMaxBuffer = 5000

func (p *lokiPusher) add(e accesslog.Entry) {
	p.mu.Lock()
	if len(p.buf) >= lokiMaxBuffer {
		p.dropped++
	} else {
		p.buf = append(p.buf, e)
	}
	p.mu.Unlock()
}

func (p *lokiPusher) take() []accesslog.Entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.buf
	p.buf = nil
	return out
}

// lokiBody groups entries into streams by their labels.
func lokiBody(entries []accesslog.Entry) ([]byte, error) {
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	byKey := map[string]*stream{}
	var order []string
	for _, e := range entries {
		host := strings.ToLower(e.Host)
		class := "other"
		if e.Status >= 100 && e.Status < 600 {
			class = fmt.Sprintf("%dxx", e.Status/100)
		}
		block := e.Block
		if block == "" {
			block = "none"
		}
		key := host + "|" + class + "|" + block
		st := byKey[key]
		if st == nil {
			st = &stream{Stream: map[string]string{"job": "caddyevolved", "host": host, "status": class, "block": block}}
			byKey[key] = st
			order = append(order, key)
		}
		line, _ := json.Marshal(e)
		st.Values = append(st.Values, [2]string{strconv.FormatInt(e.TS.UnixNano(), 10), string(line)})
	}
	streams := make([]*stream, 0, len(order))
	for _, k := range order {
		streams = append(streams, byKey[k])
	}
	return json.Marshal(map[string]any{"streams": streams})
}

func pushLoki(ctx context.Context, c *http.Client, l LokiSettings, entries []accesslog.Entry) error {
	body, err := lokiBody(entries)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(l.URL, "/")+"/loki/api/v1/push", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "caddyEvolved")
	switch {
	case l.User != "":
		req.SetBasicAuth(l.User, l.Token)
	case l.Token != "":
		req.Header.Set("Authorization", "Bearer "+l.Token)
	}
	if l.Tenant != "" {
		req.Header.Set("X-Scope-OrgID", l.Tenant)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// lokiObserve buffers an entry when Loki is on.
func (s *Server) lokiObserve(e accesslog.Entry) {
	if s.lokiOn.Load() {
		s.loki.add(e)
	}
}

// lokiLoop sends the buffer every 5 seconds. A failed batch is dropped:
// the access log on disk stays the record.
func (s *Server) lokiLoop(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	if s.loki.client == nil {
		s.loki.client = &http.Client{Timeout: 15 * time.Second}
	}
	for {
		cfg := s.loadObservability().Loki
		s.lokiOn.Store(cfg.Enabled && cfg.URL != "")
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		batch := s.loki.take()
		if len(batch) == 0 || !cfg.Enabled {
			continue
		}
		err := pushLoki(ctx, s.loki.client, cfg, batch)
		s.loki.mu.Lock()
		if err != nil {
			first := s.loki.lastErr == ""
			s.loki.lastErr = errText(err)
			s.loki.mu.Unlock()
			if first {
				s.Events.Record(events.Event{Kind: events.KindBackground, Step: "loki", OK: false, Summary: "Loki nimmt keine Logs an", Error: errText(err)})
			}
			continue
		}
		s.loki.lastErr, s.loki.lastOK = "", time.Now().UTC()
		s.loki.mu.Unlock()
	}
}

//go:embed grafana/*
var grafanaFiles embed.FS

func (s *Server) handleObservabilityGet(w http.ResponseWriter, r *http.Request) {
	o := s.loadObservability()
	o.Loki.TokenSet, o.Loki.Token = o.Loki.Token != "", ""
	s.loki.mu.Lock()
	state := map[string]any{"lastError": s.loki.lastErr, "dropped": s.loki.dropped}
	if !s.loki.lastOK.IsZero() {
		state["lastOk"] = s.loki.lastOK
	}
	s.loki.mu.Unlock()
	entries, _ := grafanaFiles.ReadDir("grafana")
	var files []string
	for _, e := range entries {
		files = append(files, e.Name())
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": o, "loki": state, "files": files})
}

func (s *Server) handleObservabilitySave(w http.ResponseWriter, r *http.Request) {
	var in observability
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.Loki.URL = strings.TrimSpace(in.Loki.URL)
	if in.Loki.Token == "" && in.Loki.TokenSet {
		prev := s.loadObservability().Loki
		if prev.Token != "" && (prev.URL != in.Loki.URL || prev.User != in.Loki.User || prev.Tenant != in.Loki.Tenant) {
			writeErr(w, http.StatusBadRequest, "token_target", "Token nach Zielwechsel neu eingeben")
			return
		}
		in.Loki.Token = prev.Token
	}
	in.Loki.TokenSet = false
	if err := in.Loki.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", errText(err))
		return
	}
	data, _ := json.MarshalIndent(in, "", "  ")
	if err := os.WriteFile(s.observabilityFile(), data, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.lokiOn.Store(in.Loki.Enabled && in.Loki.URL != "")
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "observability", OK: true, Summary: map[bool]string{true: "Loki-Versand an", false: "Loki-Versand aus"}[in.Loki.Enabled]})
	in.Loki.TokenSet, in.Loki.Token = in.Loki.Token != "", ""
	writeJSON(w, http.StatusOK, map[string]any{"settings": in})
}

// handleGrafanaFile serves the shipped dashboard and examples.
func (s *Server) handleGrafanaFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := grafanaFiles.ReadFile("grafana/" + name)
	if err != nil || strings.Contains(name, "/") {
		writeErr(w, http.StatusNotFound, "not_found", "Datei unbekannt")
		return
	}
	ct := "application/json"
	if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
		ct = "text/yaml; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(data)
}
