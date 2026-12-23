package api

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/caddyctl"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sites"
)

// caddyEvolved watches the backends of proxy sites itself: caddy's own
// active checks steer its load balancing but do not report anywhere. A
// backend is "down" after two failed probes in a row and "up" again after
// one success; each change is an event and goes to the alarm hook.

const (
	backendInterval = 20 * time.Second
	backendTimeout  = 5 * time.Second
	backendDownFail = 2
)

// UpstreamState is one probed backend address.
type UpstreamState struct {
	Address   string    `json:"address"`
	Up        bool      `json:"up"`
	Error     string    `json:"error,omitempty"`
	LatencyMs int64     `json:"latencyMs,omitempty"`
	Checked   time.Time `json:"checked"`
	fails     int
}

// BackendState sums up a site: "up", "down", "partial" or "unknown".
type BackendState struct {
	Site      string          `json:"site"`
	State     string          `json:"state"`
	Since     time.Time       `json:"since,omitzero"`
	Upstreams []UpstreamState `json:"upstreams"`
}

type backendWatch struct {
	mu       sync.Mutex
	sites    map[string]*BackendState
	onChange func(site, from, to string, st BackendState)
	probe    func(ctx context.Context, s sites.Site, addr string) error
}

func newBackendWatch() *backendWatch {
	return &backendWatch{sites: map[string]*BackendState{}, probe: probeUpstream}
}

// probeAddress turns an upstream as written in the site into host:port and
// a scheme; ok is false for what cannot be probed (sockets, placeholders).
func probeAddress(s sites.Site, up string) (scheme, hostport string, ok bool) {
	if strings.ContainsAny(up, "{}") || strings.HasPrefix(up, "unix/") {
		return "", "", false
	}
	scheme = "http"
	if s.UpstreamTLS || s.UpstreamInsecure {
		scheme = "https"
	}
	if i := strings.Index(up, "://"); i > 0 {
		scheme, up = up[:i], up[i+3:]
		if scheme == "h2c" {
			scheme = "http"
		}
	}
	up = strings.TrimSuffix(up, "/")
	if _, _, err := net.SplitHostPort(up); err != nil {
		port := "80"
		if scheme == "https" {
			port = "443"
		}
		up = net.JoinHostPort(strings.Trim(up, "[]"), port)
	}
	return scheme, up, true
}

// probeUpstream asks the health path if the site has one, else opens a TCP
// connection. A 5xx counts as down, everything else as up (a login page's
// 401 still means the app runs).
func probeUpstream(ctx context.Context, s sites.Site, addr string) error {
	scheme, hostport, ok := probeAddress(s, addr)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, backendTimeout)
	defer cancel()
	if s.HealthURI == "" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", hostport)
		if err != nil {
			return err
		}
		return c.Close()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+hostport+s.HealthURI, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "caddyEvolved-health")
	client := &http.Client{
		// Reachability only: the certificate is caddy's business.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// check probes every proxy site once.
func (b *backendWatch) check(ctx context.Context, list []sites.Site) {
	seen := map[string]bool{}
	for _, s := range list {
		if !s.Enabled || s.Mode != sites.ModeProxy || len(s.Upstreams) == 0 {
			continue
		}
		seen[s.ID] = true
		results := make([]UpstreamState, len(s.Upstreams))
		var wg sync.WaitGroup
		for i, up := range s.Upstreams {
			wg.Add(1)
			go func(i int, up string) {
				defer wg.Done()
				start := time.Now()
				err := b.probe(ctx, s, up)
				r := UpstreamState{Address: up, Up: err == nil, Checked: time.Now().UTC()}
				if err != nil {
					r.Error = errText(err)
				} else {
					r.LatencyMs = time.Since(start).Milliseconds()
				}
				results[i] = r
			}(i, up)
		}
		wg.Wait()
		b.apply(s.ID, results)
	}
	b.mu.Lock()
	for id := range b.sites {
		if !seen[id] {
			delete(b.sites, id)
		}
	}
	b.mu.Unlock()
}

func (b *backendWatch) apply(id string, results []UpstreamState) {
	b.mu.Lock()
	st, ok := b.sites[id]
	if !ok {
		st = &BackendState{Site: id, State: "unknown"}
		b.sites[id] = st
	}
	prev := map[string]UpstreamState{}
	for _, u := range st.Upstreams {
		prev[u.Address] = u
	}
	up := 0
	for i := range results {
		r := &results[i]
		p, had := prev[r.Address]
		if r.Up {
			r.fails = 0
		} else {
			r.fails = p.fails + 1
			// One failed probe is a blip: still up until the second.
			if had && p.Up && r.fails < backendDownFail {
				r.Up, r.Error = true, ""
			}
		}
		if r.Up {
			up++
		}
	}
	state := "down"
	switch {
	case up == len(results):
		state = "up"
	case up > 0:
		state = "partial"
	}
	from := st.State
	st.Upstreams = results
	var changed bool
	var snap BackendState
	if from != state {
		st.State, st.Since = state, time.Now().UTC()
		changed = from != "unknown" || state != "up"
		snap = *st
		snap.Upstreams = append([]UpstreamState(nil), results...)
	}
	fn := b.onChange
	b.mu.Unlock()
	if changed && fn != nil {
		fn(id, from, state, snap)
	}
}

// List returns the current states, sorted by site.
func (b *backendWatch) List() []BackendState {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BackendState, 0, len(b.sites))
	for _, st := range b.sites {
		c := *st
		c.Upstreams = append([]UpstreamState(nil), st.Upstreams...)
		out = append(out, c)
	}
	sortBackends(out)
	return out
}

func sortBackends(v []BackendState) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j].Site < v[j-1].Site; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

func (s *Server) backendLoop(ctx context.Context) {
	s.Backends.onChange = func(site, from, to string, st BackendState) {
		var errs []string
		for _, u := range st.Upstreams {
			if !u.Up {
				errs = append(errs, u.Address+": "+u.Error)
			}
		}
		ok := to == "up"
		summary := fmt.Sprintf("Backend von %s: %s", site, map[string]string{"up": "wieder erreichbar", "down": "nicht erreichbar", "partial": "teilweise erreichbar"}[to])
		s.Events.Record(events.Event{Kind: events.KindProxy, Step: "backend", OK: ok, Summary: summary, Error: strings.Join(errs, "; "),
			Meta: map[string]any{"site": site, "from": from, "to": to}})
		if s.alarm != nil {
			s.alarm("backend", site, ok, summary, strings.Join(errs, "; "))
		}
	}
	tick := time.NewTicker(backendInterval)
	defer tick.Stop()
	for {
		if list, err := s.Sites.List(); err == nil {
			s.Backends.check(ctx, list)
			s.recordUptime(list, time.Now())
		}
		select {
		case <-ctx.Done():
			s.uptime.Save()
			return
		case <-tick.C:
		}
	}
}

// caddyAdminHealth asks caddy's admin API for its config: a running caddy
// that answers there has loaded a config (Audit B9).
func (s *Server) caddyAdminHealth(ctx context.Context) error {
	listen := s.stateAdminListen()
	if listen == "" || listen == "off" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := caddyctl.NewAdmin(caddyctl.AdminURL(listen)).Config(ctx)
	return err
}

func (s *Server) handleBackends(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"backends": s.Backends.List(), "interval": backendInterval.String()}
	if err := s.caddyAdminHealth(r.Context()); err != nil {
		out["caddyAdmin"] = "Fehler: " + errText(err)
	} else {
		out["caddyAdmin"] = "ok"
	}
	writeJSON(w, http.StatusOK, out)
}

// caddyAdminHealthRetry gives a restarting caddy a few seconds.
func (s *Server) caddyAdminHealthRetry(ctx context.Context) error {
	var err error
	for i := 0; i < 5; i++ {
		if err = s.caddyAdminHealth(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Second):
		}
	}
	return err
}
