package builder

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/internal/caddyctl"
)

// WAFProbe is one request with an allowed method through one site's WAF.
type WAFProbe struct {
	Site   string
	Method string
	Host   string
	Port   int
}

// WAFSelfTest produces the standalone self-test Caddyfile and its probes.
// port(i) is the loopback port of the i-th test server.
type WAFSelfTest func(port func(i int) int) (caddyfile string, probes []WAFProbe, err error)

type probeFail struct {
	Probe  WAFProbe
	Status int
	Err    error
}

var reRuleID = regexp.MustCompile(`\[id \\?"(\d+)\\?"\]`)

// ruleIDs lists the CRS rule ids in caddy's log, in first-seen order.
func ruleIDs(log string) []string {
	var out []string
	for _, m := range reRuleID.FindAllStringSubmatch(log, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// sendProbes sends every probe and returns those that did not pass. A 403
// is the WAF refusing an allowed method; any other non-2xx/3xx counts too.
func sendProbes(ctx context.Context, probes []WAFProbe) []probeFail {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var fails []probeFail
	for _, p := range probes {
		req, err := http.NewRequestWithContext(ctx, p.Method, fmt.Sprintf("http://127.0.0.1:%d/", p.Port), nil)
		if err != nil {
			fails = append(fails, probeFail{Probe: p, Err: err})
			continue
		}
		req.Host = p.Host
		req.Header.Set("User-Agent", "Mozilla/5.0 (caddyEvolved build self-test)")
		req.Header.Set("Accept", "*/*")
		resp, err := client.Do(req)
		if err != nil {
			fails = append(fails, probeFail{Probe: p, Err: err})
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			fails = append(fails, probeFail{Probe: p, Status: resp.StatusCode})
		}
	}
	return fails
}

// freePorts reserves n loopback ports by binding and releasing them.
func freePorts(n int) ([]int, error) {
	out := make([]int, 0, n)
	var ls []net.Listener
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ls = append(ls, l)
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	return out, nil
}

// lockedBuffer collects the caddy output while probes run.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// runWAFSelfTest starts bin with the self-test config and sends the probes.
// ran is false when there is nothing to test (no hook or no site with a WAF).
func (m *Manager) runWAFSelfTest(ctx context.Context, bin string, log func(string)) (out string, ran bool, err error) {
	if m.wafTest == nil {
		return "", false, nil
	}
	out, err = m.wafSelfTest(ctx, bin, log, &ran)
	return out, ran, err
}

func (m *Manager) wafSelfTest(ctx context.Context, bin string, log func(string), ran *bool) (string, error) {
	// Reserve enough ports for every site; unused ones cost nothing.
	ports, err := freePorts(64)
	if err != nil {
		return "", err
	}
	cfg, probes, err := m.wafTest(func(i int) int {
		if i < len(ports) {
			return ports[i]
		}
		return 0
	})
	if err != nil {
		return "", fmt.Errorf("Selbsttest-Konfiguration: %w", err)
	}
	if len(probes) == 0 {
		return "", nil
	}
	*ran = true
	for _, p := range probes {
		if p.Port == 0 {
			return "", fmt.Errorf("zu viele Sites mit WAF für den Selbsttest")
		}
	}
	scratch, err := os.MkdirTemp(m.tmpDir(), "waftest-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(scratch)
	file := filepath.Join(scratch, "Caddyfile")
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
		return "", err
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(rctx, bin, "run", "--config", file, "--adapter", "caddyfile")
	cmd.Env = append(append(os.Environ(), envFileVars(m.envFile)...), caddyctl.ScratchEnv(scratch)...)
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	prepareCmd(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("Selbsttest-caddy starten: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		cancel()
		<-exited
	}()

	// Wait until every test server listens; loading CRS takes a few seconds.
	seen := map[int]bool{}
	for _, p := range probes {
		seen[p.Port] = false
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		ready := true
		for port, ok := range seen {
			if ok {
				continue
			}
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
			if err != nil {
				ready = false
				continue
			}
			c.Close()
			seen[port] = true
		}
		if ready {
			break
		}
		select {
		case err := <-exited:
			exited <- err
			return tail(out.String(), 4000), fmt.Errorf("Selbsttest-caddy beendet sich sofort: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return tail(out.String(), 4000), fmt.Errorf("Selbsttest-caddy lauscht nach 90 s noch nicht")
		}
	}

	fails := sendProbes(rctx, probes)
	time.Sleep(200 * time.Millisecond) // let caddy flush the deny log lines
	logText := out.String()
	if len(fails) == 0 {
		log(fmt.Sprintf("WAF-Selbsttest: %d Anfrage(n) mit erlaubter Methode gingen durch – ok", len(probes)))
		return "", nil
	}
	ids := ruleIDs(logText)
	var msgs []string
	for _, f := range fails {
		if f.Err != nil {
			msgs = append(msgs, fmt.Sprintf("%s: %s / → %v", f.Probe.Site, f.Probe.Method, f.Err))
		} else {
			msgs = append(msgs, fmt.Sprintf("%s: %s / → %d", f.Probe.Site, f.Probe.Method, f.Status))
		}
	}
	msg := strings.Join(msgs, "; ")
	if len(ids) > 0 {
		msg += " (Regel " + strings.Join(ids, ", ") + ")"
	}
	return tail(logText, 4000), fmt.Errorf("WAF blockt erlaubte Anfragen: %s", msg)
}
