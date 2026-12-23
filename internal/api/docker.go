package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/dockerhost"
	"caddyevolved/internal/presets"
	"caddyevolved/internal/sites"
)

// Containers of Docker hosts (I1) and app templates (I2). Both only suggest:
// a site exists once the operator saves it.

func (s *Server) dockerFile() string    { return filepath.Join(s.Paths.Etc, "docker.json") }
func (s *Server) dockerKeyFile() string { return filepath.Join(s.Paths.Etc, "docker_ssh_key") }

var dockerMu sync.Mutex // guards docker.json

// dockerOut is a host without its private key.
type dockerOut struct {
	dockerhost.Host
	HasKey bool `json:"hasKey"`
}

func (s *Server) handleDockerHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := dockerhost.Load(s.dockerFile())
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	out := []dockerOut{}
	for _, h := range hosts {
		o := dockerOut{Host: h, HasKey: h.Key != ""}
		o.Key = ""
		out = append(out, o)
	}
	_, sockErr := os.Stat(dockerhost.DefaultSocket)
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out, "socketFound": sockErr == nil})
}

// handleDockerSSHKey creates caddyEvolved's key on first use.
func (s *Server) handleDockerSSHKey(w http.ResponseWriter, r *http.Request) {
	dockerMu.Lock()
	defer dockerMu.Unlock()
	key, err := dockerhost.PublicKey(s.dockerKeyFile())
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": key})
}

func (s *Server) handleDockerSave(w http.ResponseWriter, r *http.Request) {
	var h dockerhost.Host
	if err := decode(r, &h); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	h.ID = r.PathValue("id")
	h.Normalize()
	dockerMu.Lock()
	defer dockerMu.Unlock()
	hosts, err := dockerhost.Load(s.dockerFile())
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	i := slices.IndexFunc(hosts, func(x dockerhost.Host) bool { return x.ID == h.ID })
	if i >= 0 {
		old := hosts[i]
		if h.Key == "" && h.Cert != "" && h.Cert == old.Cert {
			h.Key = old.Key // the UI never sees it
		}
		if h.SSH != old.SSH {
			h.HostKey = "" // another server: confirm again
		}
	}
	if err := h.Validate(); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid", errText(err))
		return
	}
	if i >= 0 {
		hosts[i] = h
	} else {
		hosts = append(hosts, h)
	}
	if err := dockerhost.Save(s.dockerFile(), hosts); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDockerDelete(w http.ResponseWriter, r *http.Request) {
	dockerMu.Lock()
	defer dockerMu.Unlock()
	hosts, err := dockerhost.Load(s.dockerFile())
	if err == nil {
		hosts = slices.DeleteFunc(hosts, func(x dockerhost.Host) bool { return x.ID == r.PathValue("id") })
		err = dockerhost.Save(s.dockerFile(), hosts)
	}
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// containerOut adds what caddyEvolved knows about a container.
type containerOut struct {
	dockerhost.Container
	App     string `json:"app,omitempty"`     // template id
	AppName string `json:"appName,omitempty"` // its name
	// Upstream is the port a new site would use, HTTPS its protocol.
	Upstream string `json:"upstream"`
	HTTPS    bool   `json:"https,omitempty"`
	Site     string `json:"site,omitempty"` // already proxied by
}

type dockerResult struct {
	Host       string         `json:"host"`
	Name       string         `json:"name"`
	Containers []containerOut `json:"containers"`
	Error      string         `json:"error,omitempty"`
	// HostKey and Fingerprint ask for confirmation of an SSH server.
	HostKey     string `json:"hostKey,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (s *Server) handleDockerContainers(w http.ResponseWriter, r *http.Request) {
	hosts, err := dockerhost.Load(s.dockerFile())
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	list, _ := s.loadPresets()
	siteList, _ := s.Sites.List()
	known := func(image string) []int {
		if p, ok := presets.ByImage(list, image); ok {
			return p.App.Ports
		}
		return nil
	}
	out := make([]dockerResult, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := dockerResult{Host: h.ID, Name: h.Name, Containers: []containerOut{}}
			cs, err := dockerhost.List(r.Context(), h, s.dockerKeyFile(), known)
			var unknown *dockerhost.UnknownHostKey
			if errors.As(err, &unknown) {
				res.HostKey, res.Fingerprint = unknown.Key, unknown.Fingerprint
			}
			res.Error = errText(err)
			for _, c := range cs {
				res.Containers = append(res.Containers, describeContainer(c, list, siteList))
			}
			out[i] = res
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func describeContainer(c dockerhost.Container, list []presets.ConfigPreset, siteList []sites.Site) containerOut {
	o := containerOut{Container: c}
	p, ok := presets.ForApp(list, c.Profile)
	if !ok {
		p, ok = presets.ByImage(list, c.Image)
	}
	var plain, secure []int
	if ok {
		o.App, o.AppName = p.AppID(), strings.TrimPrefix(p.Name, "App: ")
		plain, secure = p.App.Ports, p.App.HTTPSPorts
	}
	// Label first, then the app's own port, then the first published one.
	best := 0
	rank := func(x dockerhost.Port) int {
		switch {
		case c.Port != 0 && x.Private == c.Port:
			return 0
		case slices.Contains(plain, x.Private):
			return 1
		case slices.Contains(secure, x.Private):
			return 2
		case x.LocalOnly:
			return 4
		}
		return 3
	}
	for i := range c.Ports {
		if rank(c.Ports[i]) < rank(c.Ports[best]) {
			best = i
		}
	}
	o.Upstream = c.Ports[best].Upstream
	o.HTTPS = slices.Contains(secure, c.Ports[best].Private) || c.Ports[best].Private == 443
	for _, st := range siteList {
		for _, up := range st.Upstreams {
			if slices.ContainsFunc(c.Ports, func(x dockerhost.Port) bool { return x.Upstream == up }) {
				o.Site = st.ID
			}
		}
	}
	return o
}

// ---------- App templates ----------

type appOut struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Text       string `json:"description"`
	Notes      string `json:"notes,omitempty"`
	WAFProfile bool   `json:"wafProfile"`
	Ports      []int  `json:"ports"`
}

func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	list, _ := s.loadPresets()
	out := []appOut{}
	for _, p := range list {
		if p.App != nil {
			_, waf := presets.Find(list, "waf-profile-"+p.AppID())
			out = append(out, appOut{ID: p.AppID(), Name: strings.TrimPrefix(p.Name, "App: "), Text: p.Description, Notes: p.Risks, WAFProfile: waf, Ports: p.App.Ports})
		}
	}
	slices.SortFunc(out, func(a, b appOut) int { return strings.Compare(a.Name, b.Name) })
	writeJSON(w, http.StatusOK, map[string]any{"apps": out})
}

// handleAppSite fills a site from a template without saving it. Sent fields
// (domains, upstreams …) are the base.
func (s *Server) handleAppSite(w http.ResponseWriter, r *http.Request) {
	site := sites.Site{Mode: sites.ModeProxy, TLS: sites.TLSAuto, Compress: true, Enabled: true}
	if err := decode(r, &site); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	list, _ := s.loadPresets()
	p, ok := presets.ForApp(list, r.PathValue("app"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("App %q: %v", r.PathValue("app"), os.ErrNotExist))
		return
	}
	// Only the site part counts here; a name lets Apply address the draft.
	id := site.ID
	if site.ID == "" {
		site.ID = "draft"
	}
	res, err := presets.Apply(list, p, s.loadGlobal(), []sites.Site{site}, []string{site.ID})
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "preset", errText(err))
		return
	}
	out := res.Sites[0]
	out.ID = id
	noWAF := out.WAF != nil && !s.Sites.Options().Caps.WAF
	if noWAF {
		out.WAF = site.WAF // the plugin is not built in
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": out, "notes": p.Risks, "wafMissing": noWAF})
}

// handleAppDetect opens the start page of a backend and looks for an app.
func (s *Server) handleAppDetect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Upstream string `json:"upstream"`
		HTTPS    bool   `json:"https"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	scheme, hostport, ok := probeAddress(sites.Site{UpstreamTLS: req.HTTPS}, strings.TrimSpace(req.Upstream))
	if host, _, err := net.SplitHostPort(hostport); !ok || err != nil || host == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "upstream: host:port")
		return
	}
	body, err := startPage(r.Context(), scheme+"://"+hostport+"/")
	if err != nil {
		writeErr(w, http.StatusBadGateway, "unreachable", errText(err))
		return
	}
	list, _ := s.loadPresets()
	out := map[string]any{"app": ""}
	if p, ok := presets.ByPage(list, body); ok {
		out["app"], out["name"] = p.AppID(), strings.TrimPrefix(p.Name, "App: ")
	}
	writeJSON(w, http.StatusOK, out)
}

// startPage reads up to 256 KiB, following redirects on the same host only.
func startPage(ctx context.Context, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	first, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // LAN backends are self-signed; nothing secret is sent
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 4 || next.URL.Hostname() != first.Hostname() {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "caddyEvolved")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return string(data), err
}
