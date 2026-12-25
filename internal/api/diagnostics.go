package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/ai"
	"caddyevolved/internal/config"
	"caddyevolved/internal/probe"
	"caddyevolved/internal/sites"
)

type diagnosticOptions struct {
	Hours     int      `json:"hours"`
	Changes   bool     `json:"changes"`
	AI        bool     `json:"ai"`
	AIChanges *bool    `json:"aiChanges,omitempty"`
	Language  string   `json:"language"`
	Muted     []string `json:"muted,omitempty"`
}
type diagnosticIssue struct {
	Site   string    `json:"site"`
	Host   string    `json:"host"`
	Code   string    `json:"code"`
	Status int       `json:"status,omitempty"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Count  int       `json:"count"`
}
type diagnosticReport struct {
	History  []diagnosticRun   `json:"history,omitempty"`
	Options  diagnosticOptions `json:"options"`
	Issues   []diagnosticIssue `json:"issues"`
	Last     time.Time         `json:"last,omitzero"`
	LastFull time.Time         `json:"lastFull,omitzero"`
	LastAI   time.Time         `json:"lastAI,omitzero"`
	Scope    string            `json:"scope"`
	Advice   string            `json:"advice"`
	AIFailed bool              `json:"aiFailed"`
	Checked  int               `json:"checked"`
}

func (s *Server) diagnosticFile() string { return filepath.Join(s.Paths.StateDir, "diagnostics.json") }
func (s *Server) readDiagnostics() (diagnosticReport, error) {
	s.diagnosticMu.Lock()
	defer s.diagnosticMu.Unlock()
	var state diagnosticReport
	b, err := os.ReadFile(s.diagnosticFile())
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(b, &state)
	return state, err
}
func (s *Server) saveDiagnostics(d diagnosticReport) error {
	s.diagnosticMu.Lock()
	defer s.diagnosticMu.Unlock()
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	path := s.diagnosticFile()
	f, err := os.CreateTemp(filepath.Dir(path), ".diagnostics-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func diagnosticCode(a probe.Answer, err error, st sites.Site) string {
	switch {
	case err != nil && (probe.IsNoCertAlert(err) || probe.IsCertError(err)):
		return "certificate"
	case err != nil:
		return "connection"
	case a.CertErr != nil || a.Code == 526:
		return "certificate"
	case a.Code == 525:
		return "handshake"
	case a.Code == 502 && st.UpstreamTLS:
		return "upstreamTLS"
	case a.Code == 502:
		return "upstream"
	case a.Code == 401 || a.Code == 407:
		return ""
	case a.Code == 403:
		return "denied"
	case a.Code >= 400:
		return "http"
	}
	return ""
}
func mergeDiagnostics(old, fresh []diagnosticIssue, scope string, now time.Time) []diagnosticIssue {
	type key struct{ site, host, code string }
	prev := map[key]diagnosticIssue{}
	var out []diagnosticIssue
	for _, i := range old {
		if scope != "" && scope != i.Site {
			out = append(out, i)
			continue
		}
		prev[key{i.Site, i.Host, i.Code}] = i
	}
	seen := map[key]bool{}
	for _, i := range fresh {
		k := key{i.Site, i.Host, i.Code}
		if seen[k] {
			continue
		}
		seen[k] = true
		i.First = now
		i.Last = now
		i.Count = 1
		if p, ok := prev[k]; ok {
			i.First = p.First
			i.Count = p.Count + 1
		}
		out = append(out, i)
	}
	return out
}

// Only fixed diagnostic codes and numeric counts cross the provider boundary.
func diagnosticPayload(issues []diagnosticIssue) string {
	counts := map[string]int{}
	for _, i := range issues {
		switch i.Code {
		case "certificate", "connection", "handshake", "upstreamTLS", "upstream", "denied", "http", "expiring", "missingDNS", "unverified":
			counts[i.Code]++
		}
	}
	data, _ := json.Marshal(counts)
	return string(data)
}
func (s *Server) diagnosticAdvice(ctx context.Context, issues []diagnosticIssue, lang string) (string, error) {
	cfg := s.loadAIConfig()
	if !cfg.Configured() {
		return "", errors.New("AI unavailable")
	}
	p, err := s.newAIProvider(cfg)
	if err != nil {
		return "", err
	}
	language := "English"
	if lang == "de" {
		language = "German"
	}
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	msg, err := p.Turn(c, "Explain these aggregate local Caddy diagnostic counts in "+language+". Give brief, safe checks. upstreamTLS is a 502 with TLS configured, not proof of a protocol mismatch. Never recommend disabling TLS verification. No commands.", nil, []ai.Message{{Role: ai.RoleUser, Text: diagnosticPayload(issues)}})
	if err != nil {
		return "", err
	}
	return string([]rune(msg.Text)[:min(4000, len([]rune(msg.Text)))]), nil
}

// Reject ambiguous encodings and webhook routes under application prefixes.
func diagnosticPath(path string) (string, bool) {
	if path == "" {
		return "/", true
	}
	decoded, err := url.PathUnescape(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(decoded, "//") ||
		strings.ContainsAny(decoded, "%?#\\\r\n\x00") || strings.Contains(strings.ToLower(decoded), "/webhook") {
		return "", false
	}
	return path, true
}

func (s *Server) checkDiagnostics(ctx context.Context, d *diagnosticReport, scope string, useAI bool) error {
	list, err := s.Sites.List()
	if err != nil {
		return err
	}
	state, _ := config.LoadState(s.Paths.StateFile)
	env := probe.Env{HTTPPort: state.HTTPPort, HTTPSPort: state.HTTPSPort}
	if env.HTTPPort == 0 {
		env.HTTPPort = 80
	}
	if env.HTTPSPort == 0 {
		env.HTTPSPort = 443
	}
	var fresh []diagnosticIssue
	d.Checked = 0
	for _, st := range list {
		if !st.Enabled || st.Mode == sites.ModeRaw || scope != "" && scope != st.ID {
			continue
		}
		for _, dom := range st.Domains {
			host, ok := probe.Host(dom)
			if !ok {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			path, ok := diagnosticPath(st.HealthURI)
			if !ok {
				continue
			}
			a, e := probe.LocalPath(ctx, st, host, env, path)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			d.Checked++
			add := func(code string) {
				fresh = append(fresh, diagnosticIssue{Site: st.ID, Host: host, Code: code, Status: a.Code})
			}
			if code := diagnosticCode(a, e, st); code != "" {
				add(code)
			}
			if len(a.Chain) > 0 && time.Until(a.Chain[0].NotAfter) < 14*24*time.Hour {
				add("expiring")
			}
			if st.UpstreamTLS && st.UpstreamInsecure {
				add("unverified")
			}
			if st.TLS == sites.TLSAuto && cloudflareOrigin(st) {
				add("missingDNS")
			}
		}
	}
	if scope != "" && d.Checked == 0 {
		return errors.New("no testable site")
	}
	now := time.Now().UTC()
	d.Issues = mergeDiagnostics(d.Issues, fresh, scope, now)
	d.Scope = scope
	d.Last = now
	d.recordRun(fresh)
	if scope == "" {
		d.LastFull = now
	}
	d.Advice = ""
	d.AIFailed = false
	included := slices.DeleteFunc(fresh, func(i diagnosticIssue) bool { return slices.Contains(d.Options.Muted, i.Site+"|"+i.Host+"|"+i.Code) })
	if useAI && len(included) > 0 {
		d.LastAI = now
		d.Advice, err = s.diagnosticAdvice(ctx, included, d.Options.Language)
		d.AIFailed = err != nil
	}
	return s.saveDiagnostics(*d)
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		if !s.diagnosticRunning.CompareAndSwap(false, true) {
			writeErr(w, 409, "busy", "Check already running")
			return
		}
		defer s.diagnosticRunning.Store(false)
	}
	d, err := s.readDiagnostics()
	if err != nil {
		writeErr(w, 500, "read", "Cannot load diagnostics")
		return
	}
	switch r.Method {
	case "PUT":
		var opts diagnosticOptions
		if decode(r, &opts) != nil || opts.Hours < 0 || opts.Hours > 168 || len(opts.Muted) > 256 || (opts.AI || opts.AIChanges != nil && *opts.AIChanges) && !s.loadAIConfig().Configured() {
			writeErr(w, 400, "bad_settings", "Check interval or AI configuration")
			return
		}
		d.Options = opts
		err = s.saveDiagnostics(d)
	case "POST":
		var req struct {
			Site string `json:"site"`
			AI   bool   `json:"ai"`
		}
		if decode(r, &req) != nil {
			writeErr(w, 400, "bad_request", "Invalid diagnostic request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		err = s.checkDiagnostics(ctx, &d, req.Site, req.AI)
	}
	if err != nil {
		writeErr(w, 500, "diagnostics", "Could not complete the check")
		return
	}
	writeJSON(w, 200, d)
}

func (d diagnosticReport) scheduled(now time.Time) bool {
	last := d.LastFull
	if last.IsZero() && d.Scope == "" {
		last = d.Last
	}
	return d.Options.Hours > 0 && now.Sub(last) >= time.Duration(d.Options.Hours)*time.Hour
}

func (d diagnosticReport) automaticAI(now time.Time, scheduled, changed bool) bool {
	// Older configurations used a single switch for both triggers.
	onChange := d.Options.AI
	if d.Options.AIChanges != nil {
		onChange = *d.Options.AIChanges
	}
	return now.Sub(d.LastAI) >= time.Hour && (scheduled && d.Options.AI || changed && onChange)
}

// A stable configuration over two polls coalesces multi-site edits and reloads.
func (s *Server) diagnosticLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var previous, candidate string
	var lastAttempt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			d, err := s.readDiagnostics()
			if err != nil {
				continue
			}
			scheduled, changed := d.scheduled(now), false
			if d.Options.Changes {
				list, err := s.Sites.List()
				if err != nil {
					continue
				}
				b, err := json.Marshal([]any{list, s.loadGlobal(), s.Sites.Options().Caps})
				if err != nil {
					continue
				}
				hash := fmt.Sprintf("%x", sha256.Sum256(b))
				if previous == "" {
					previous = hash
				}
				if hash != previous && hash == candidate {
					changed = true
				}
				candidate = hash
			} else {
				previous = ""
				candidate = ""
			}
			if (!scheduled && !changed) || now.Sub(lastAttempt) < time.Minute || !s.diagnosticRunning.CompareAndSwap(false, true) {
				continue
			}
			lastAttempt = now
			current, err := s.readDiagnostics()
			if err == nil && sameJSONValue(current.Options, d.Options) && current.Last.Equal(d.Last) {
				c, cancel := context.WithTimeout(ctx, 2*time.Minute)
				err = s.checkDiagnostics(c, &current, "", current.automaticAI(now, scheduled, changed))
				cancel()
				if err == nil && changed {
					previous = candidate
				}
			}
			s.diagnosticRunning.Store(false)
		}
	}
}
