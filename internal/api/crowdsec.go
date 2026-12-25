package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/cmdx"
	"caddyevolved/internal/events"
	"caddyevolved/internal/platform"
	"caddyevolved/internal/secrets"
)

// CrowdSec runs as its own service next to caddy: the engine reads the
// access log and decides, the bouncer plugin in caddy asks it per request.
// caddyEvolved installs the engine only on a button press, from CrowdSec's
// official package repository, and never ships it.

const (
	crowdsecBouncerName = "caddyevolved"
	crowdsecKeyEnv      = "CROWDSEC_API_KEY"
	crowdsecRepoKey     = "https://packagecloud.io/crowdsec/crowdsec/gpgkey"
	crowdsecRepo        = "https://packagecloud.io/crowdsec/crowdsec"
	crowdsecMetrics     = "http://127.0.0.1:6060/metrics"
)

// crowdsecDockerHint is shown in the container image: there the engine is
// a container of its own.
const crowdsecDockerHint = `services:
  crowdsec:
    image: crowdsecurity/crowdsec:latest
    restart: unless-stopped
    environment:
      COLLECTIONS: crowdsecurity/caddy
      # gleicher Wert wie CROWDSEC_API_KEY in caddyEvolved (Plugins → CrowdSec)
      BOUNCER_KEY_caddyevolved: "<langer Zufallswert>"
    volumes:
      - ./data/var/log/caddy:/var/log/caddyevolved:ro
      - ./crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro
      - ./crowdsec/db:/var/lib/crowdsec/data
      - ./crowdsec/config:/etc/crowdsec
    ports:
      - "127.0.0.1:8080:8080"
# ./crowdsec/acquis.yaml:
#   filenames: [/var/log/caddyevolved/access.log]
#   labels: {type: caddy}`

type crowdsecStatus struct {
	Acquisition string `json:"acquisition,omitempty"`
	Plugin      bool   `json:"plugin"`
	Enabled     bool   `json:"enabled"`
	APIURL      string `json:"apiUrl"`
	KeySet      bool   `json:"keySet"`
	Container   bool   `json:"container"`
	// Engine: "ok", "unreachable" or "" (not checked: switched off).
	Engine      string `json:"engine,omitempty"`
	EngineError string `json:"engineError,omitempty"`
	// LastPull is when the caddyEvolved bouncer last fetched decisions.
	LastPull *time.Time `json:"lastPull,omitempty"`
	// Decisions is the number of active decisions; -1 unknown.
	Decisions int    `json:"decisions"`
	CanSetup  bool   `json:"canSetup"`
	SetupHint string `json:"setupHint,omitempty"`
	Docker    string `json:"docker,omitempty"`
}

// crowdsecHost bundles what setup and status touch on the host, so tests
// can point it at a temp dir and a fake runner.
type crowdsecHost struct {
	runner    cmdx.Runner
	etc       string
	root      bool
	container bool
	osRelease map[string]string
	fetch     func(ctx context.Context, url string) ([]byte, error)
	client    *http.Client
}

func (s *Server) crowdsecHost() crowdsecHost {
	return crowdsecHost{
		runner: s.Runner, etc: "/etc", root: os.Geteuid() == 0, container: platform.InContainer(),
		osRelease: readOSRelease("/etc/os-release"), fetch: fetchSmall, client: &http.Client{Timeout: 4 * time.Second},
	}
}

func readOSRelease(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

func fetchSmall(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// aptDistro returns debian or ubuntu and the release codename, the two
// parts of CrowdSec's repository path.
func (h crowdsecHost) aptDistro() (string, string, error) {
	id, like, code := h.osRelease["ID"], h.osRelease["ID_LIKE"], h.osRelease["VERSION_CODENAME"]
	switch {
	case code == "":
		return "", "", errors.New("Release-Name des Systems unbekannt (/etc/os-release)")
	case id == "debian" || id == "ubuntu":
		return id, code, nil
	case strings.Contains(like, "ubuntu"):
		return "ubuntu", h.osRelease["UBUNTU_CODENAME"], nil
	case strings.Contains(like, "debian"):
		return "debian", code, nil
	}
	return "", "", fmt.Errorf("automatische Einrichtung nur auf Debian/Ubuntu – auf %s bitte nach crowdsec.net installieren", firstNonEmptyStr(h.osRelease["PRETTY_NAME"], id, "diesem System"))
}

func (h crowdsecHost) setupBlocker() string {
	switch {
	case h.container:
		return "Im Docker-Image läuft CrowdSec als eigener Container – Vorlage unten."
	case !h.root:
		return "caddyEvolved läuft nicht als root und kann keine Pakete installieren."
	}
	if _, _, err := h.aptDistro(); err != nil {
		return err.Error()
	}
	return ""
}

func (h crowdsecHost) has(ctx context.Context, name string) bool {
	_, err := h.runner.Output(ctx, cmdx.Cmd{Name: "sh", Args: []string{"-c", "command -v " + name}})
	return err == nil
}

// bouncerLastPull reads `cscli bouncers list` for the caddyEvolved bouncer.
func (h crowdsecHost) bouncerLastPull(ctx context.Context) (time.Time, bool) {
	out, err := h.runner.Output(ctx, cmdx.Cmd{Name: "cscli", Args: []string{"bouncers", "list", "-o", "json"}})
	if err != nil {
		return time.Time{}, false
	}
	var list []struct {
		Name     string    `json:"name"`
		LastPull time.Time `json:"last_pull"`
		Revoked  bool      `json:"revoked"`
	}
	if json.Unmarshal(out, &list) != nil {
		return time.Time{}, false
	}
	for _, b := range list {
		if b.Name == crowdsecBouncerName && !b.Revoked {
			return b.LastPull, true
		}
	}
	return time.Time{}, false
}

// activeDecisions sums cs_active_decisions from the engine's metrics.
func (h crowdsecHost) activeDecisions(ctx context.Context) int {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, crowdsecMetrics, nil)
	resp, err := h.client.Do(req)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return -1
	}
	return parseActiveDecisions(io.LimitReader(resp.Body, 8<<20))
}

func parseActiveDecisions(r io.Reader) int {
	sum, seen := 0.0, false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, "cs_active_decisions") {
			continue
		}
		f := strings.Fields(l)
		if v, err := strconv.ParseFloat(f[len(f)-1], 64); err == nil {
			sum, seen = sum+v, true
		}
	}
	if !seen {
		return -1
	}
	return int(sum)
}

// engineReachable asks the Local API for its health.
func (h crowdsecHost) engineReachable(ctx context.Context, apiURL string) error {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("Adresse %q ungültig", apiURL)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiURL, "/")+"/health", nil)
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// Older engines have no /health; any answer of the API counts.
	if resp.StatusCode >= 500 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Server) crowdsecState(ctx context.Context) crowdsecStatus {
	g := s.loadGlobal()
	g.Normalize()
	h := s.crowdsecHost()
	env, _ := secrets.New(s.Paths.EnvFile).Read()
	st := crowdsecStatus{
		Plugin: s.Sites.Options().Caps.CrowdSec, Enabled: g.CrowdSec.Enabled, APIURL: g.CrowdSec.APIURL,
		KeySet: env[crowdsecKeyEnv] != "", Container: h.container, Decisions: -1,
	}
	st.SetupHint = h.setupBlocker()
	st.CanSetup = st.SetupHint == ""
	if h.container {
		st.Docker = crowdsecDockerHint
	} else {
		st.Acquisition = h.acquisitionStatus(s.Paths.AccessLog)
	}
	if !g.CrowdSec.Enabled && !st.KeySet {
		return st
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := h.engineReachable(cctx, g.CrowdSec.APIURL); err != nil {
		st.Engine, st.EngineError = "unreachable", errText(err)
	} else {
		st.Engine = "ok"
	}
	if t, ok := h.bouncerLastPull(cctx); ok && !t.IsZero() {
		st.LastPull = &t
	}
	if u, err := url.Parse(g.CrowdSec.APIURL); err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		st.Decisions = h.activeDecisions(cctx)
	}
	return st
}

// This only checks the local acquisition configuration. Engine metrics are
// needed to verify that new lines have actually been consumed.
func (h crowdsecHost) acquisitionStatus(logPath string) string {
	data, err := os.ReadFile(filepath.Join(h.etc, "crowdsec", "acquis.d", "caddyevolved.yaml"))
	if err != nil {
		return "unknown"
	}
	if !strings.Contains(string(data), "  - "+logPath+"\n") {
		return "mismatch"
	}
	info, err := os.Stat(logPath)
	if err != nil || !info.Mode().IsRegular() {
		return "missing"
	}
	return "configured"
}

func (s *Server) handleCrowdSecStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.crowdsecState(r.Context()))
}

// setupStep is one line of the setup report; output never holds the key.
type setupStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}

func (s *Server) handleCrowdSecSetup(w http.ResponseWriter, r *http.Request) {
	h := s.crowdsecHost()
	if why := h.setupBlocker(); why != "" {
		writeErr(w, http.StatusConflict, "crowdsec_setup", why)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	var req struct {
		Observe bool `json:"observe"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			writeErr(w, 400, "bad_request", errText(err))
			return
		}
	}
	steps, err := s.configureCrowdSec(ctx, h, req.Observe)
	ok := err == nil
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "crowdsec", OK: ok, Summary: "CrowdSec einrichten", Error: errText(err)})
	out := map[string]any{"steps": steps, "ok": ok, "status": s.crowdsecState(r.Context())}
	if err != nil {
		out["error"] = errText(err)
	}
	writeJSON(w, http.StatusOK, out)
}

// crowdsecSetup installs and wires the engine. Every step is idempotent, so
// running it again repairs a half-finished setup.
func (s *Server) crowdsecSetup(ctx context.Context, h crowdsecHost) ([]setupStep, error) {
	return s.configureCrowdSec(ctx, h, false)
}

func (s *Server) configureCrowdSec(ctx context.Context, h crowdsecHost, observe bool) ([]setupStep, error) {
	if observe && s.loadGlobal().CrowdSec.Enabled {
		return nil, errors.New("disable enforcement before setting up observation")
	}
	var steps []setupStep
	step := func(name string, fn func() (string, error)) error {
		out, err := fn()
		out = strings.TrimSpace(out)
		if len(out) > 2000 {
			out = "…" + out[len(out)-2000:]
		}
		if err != nil {
			out = strings.TrimSpace(out + "\n" + err.Error())
		}
		steps = append(steps, setupStep{Name: name, OK: err == nil, Output: out})
		return err
	}
	run := func(name string, args ...string) (string, error) {
		out, err := h.runner.Output(ctx, cmdx.Cmd{Name: name, Args: args, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
		return string(out), err
	}

	if !h.has(ctx, "cscli") {
		distro, code, err := h.aptDistro()
		if err != nil {
			return steps, err
		}
		keyring := filepath.Join(h.etc, "apt", "keyrings", "crowdsec_crowdsec-archive-keyring.asc")
		if err := step("Paketquelle von CrowdSec eintragen ("+crowdsecRepo+")", func() (string, error) {
			key, err := h.fetch(ctx, crowdsecRepoKey)
			if err != nil {
				return "", err
			}
			if !strings.Contains(string(key), "BEGIN PGP PUBLIC KEY BLOCK") {
				return "", errors.New("Antwort ist kein PGP-Schlüssel")
			}
			if err := os.MkdirAll(filepath.Dir(keyring), 0o755); err != nil {
				return "", err
			}
			if err := os.WriteFile(keyring, key, 0o644); err != nil {
				return "", err
			}
			list := fmt.Sprintf("deb [signed-by=%s] %s/%s/ %s main\n", filepath.ToSlash(keyring), crowdsecRepo, distro, code)
			if err := os.MkdirAll(filepath.Join(h.etc, "apt", "sources.list.d"), 0o755); err != nil {
				return "", err
			}
			return list, os.WriteFile(filepath.Join(h.etc, "apt", "sources.list.d", "crowdsec_crowdsec.list"), []byte(list), 0o644)
		}); err != nil {
			return steps, err
		}
		if err := step("Paketlisten laden", func() (string, error) { return run("apt-get", "update") }); err != nil {
			return steps, err
		}
		if err := step("CrowdSec installieren", func() (string, error) { return run("apt-get", "install", "-y", "crowdsec") }); err != nil {
			return steps, err
		}
	}
	if err := step("Collection crowdsecurity/caddy", func() (string, error) {
		return run("cscli", "collections", "install", "crowdsecurity/caddy")
	}); err != nil {
		return steps, err
	}
	if err := step("Access-Log von caddyEvolved auswerten", func() (string, error) {
		acq := fmt.Sprintf("# verwaltet von caddyEvolved\nfilenames:\n  - %s\nlabels:\n  type: caddy\n", s.Paths.AccessLog)
		dir := filepath.Join(h.etc, "crowdsec", "acquis.d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return acq, os.WriteFile(filepath.Join(dir, "caddyevolved.yaml"), []byte(acq), 0o644)
	}); err != nil {
		return steps, err
	}
	if err := step("Eigene Netze nie melden (Never-Ban-Liste)", func() (string, error) {
		return s.writeCrowdSecWhitelist(h)
	}); err != nil {
		return steps, err
	}
	if err := step("CrowdSec neu starten", func() (string, error) { return run("systemctl", "restart", "crowdsec") }); err != nil {
		return steps, err
	}
	if err := step("Bouncer-Key für caddy", func() (string, error) { return s.ensureBouncerKey(ctx, h) }); err != nil {
		return steps, err
	}
	if observe {
		// Keep the engine collecting events without loading a Caddy bouncer.
		return steps, nil
	}
	err := step("CrowdSec in caddyEvolved einschalten", func() (string, error) {
		g := s.loadGlobal()
		g.CrowdSec.Enabled = true
		g.CrowdSec.APIURL = "http://127.0.0.1:8080"
		g.Normalize()
		if _, err := s.applyGlobal(ctx, g, "CrowdSec eingeschaltet"); err != nil {
			return "", err
		}
		if !s.Sites.Options().Caps.CrowdSec {
			return "Das Plugin „CrowdSec-Bouncer“ fehlt noch in der Binary – unter Plugins & Build bauen; danach wirkt CrowdSec auf allen Sites.", nil
		}
		return "Alle Sites fragen CrowdSec (Ausnahmen pro Site möglich).", nil
	})
	return steps, err
}

// writeCrowdSecWhitelist keeps the stable never-ban networks out of
// CrowdSec's alerts: a parser whitelist works on every engine version.
func (s *Server) writeCrowdSecWhitelist(h crowdsecHost) (string, error) {
	var ranges []string
	if s.NeverBan != nil {
		ranges = s.NeverBan.StableRanges()
	}
	if len(ranges) == 0 {
		ranges = []string{"127.0.0.0/8", "::1/128"}
	}
	var b strings.Builder
	b.WriteString("# verwaltet von caddyEvolved – eigene Netze aus der Never-Ban-Liste\n")
	b.WriteString("name: caddyevolved/never-ban\ndescription: \"Netze, die caddyEvolved nie sperrt\"\nwhitelist:\n  reason: \"caddyEvolved Never-Ban\"\n  cidr:\n")
	for _, r := range ranges {
		if !strings.Contains(r, "/") {
			if strings.Contains(r, ":") {
				r += "/128"
			} else {
				r += "/32"
			}
		}
		fmt.Fprintf(&b, "    - %q\n", r)
	}
	dir := filepath.Join(h.etc, "crowdsec", "parsers", "s02-enrich")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d Netze", len(ranges)), os.WriteFile(filepath.Join(dir, "caddyevolved-whitelist.yaml"), []byte(b.String()), 0o644)
}

// ensureBouncerKey registers the caddyEvolved bouncer and stores its key in
// the env file. A key that is set and still registered is kept. The key is
// never part of the returned text.
func (s *Server) ensureBouncerKey(ctx context.Context, h crowdsecHost) (string, error) {
	store := secrets.New(s.Paths.EnvFile)
	env, err := store.Read()
	if err != nil {
		return "", err
	}
	if _, registered := h.bouncerLastPull(ctx); registered && env[crowdsecKeyEnv] != "" {
		return "Bouncer „" + crowdsecBouncerName + "“ ist registriert, vorhandener Key bleibt.", nil
	}
	h.runner.Output(ctx, cmdx.Cmd{Name: "cscli", Args: []string{"bouncers", "delete", crowdsecBouncerName}})
	out, err := h.runner.Output(ctx, cmdx.Cmd{Name: "cscli", Args: []string{"bouncers", "add", crowdsecBouncerName, "-o", "raw"}})
	if err != nil {
		return "", errors.New("cscli bouncers add fehlgeschlagen")
	}
	key := strings.TrimSpace(string(out))
	if key == "" || strings.ContainsAny(key, " \n\t") {
		return "", errors.New("cscli lieferte keinen Key")
	}
	env[crowdsecKeyEnv] = key
	if _, err := store.Apply(secrets.Apply{Wanted: env, Header: "Verwaltet von caddyEvolved – Zugangsdaten für Caddy-Module."}); err != nil {
		return "", err
	}
	recordCredentialEvent(s.Events, []string{crowdsecKeyEnv + ":updated"})
	return "Bouncer „" + crowdsecBouncerName + "“ angelegt, Key in " + s.Paths.EnvFile + " gespeichert (" + secrets.Digest(key) + ").", nil
}

// pushCrowdSecFeed imports a feed as CrowdSec decisions via cscli. They
// last two intervals, so a feed that stops updating ages out by itself.
// Never-ban networks are left out.
func (s *Server) pushCrowdSecFeed(ctx context.Context, l blocklists.List, entries []string) error {
	var ips, ranges []string
	for _, e := range entries {
		if s.NeverBan != nil {
			if _, hit := s.NeverBan.Check(e); hit {
				continue
			}
		}
		if strings.HasSuffix(e, "/32") || strings.HasSuffix(e, "/128") || !strings.Contains(e, "/") {
			ips = append(ips, strings.Split(e, "/")[0])
		} else {
			ranges = append(ranges, e)
		}
	}
	dur := fmt.Sprintf("%dh", int(2*l.Interval().Hours()))
	h := s.crowdsecHost()
	for scope, list := range map[string][]string{"ip": ips, "range": ranges} {
		if len(list) == 0 {
			continue
		}
		f, err := os.CreateTemp("", "cev-feed-*.txt")
		if err != nil {
			return err
		}
		f.WriteString(strings.Join(list, "\n") + "\n")
		f.Close()
		_, err = h.runner.Output(ctx, cmdx.Cmd{Name: "cscli", Args: []string{"decisions", "import", "-i", f.Name(), "--format", "values",
			"--scope", scope, "--duration", dur, "--reason", "caddyevolved-feed:" + l.ID}})
		os.Remove(f.Name())
		if err != nil {
			return fmt.Errorf("%s: Import nach CrowdSec fehlgeschlagen: %w", l.Name, err)
		}
	}
	return nil
}
