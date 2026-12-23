//go:build integration

package sites

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
)

// fakeLAPI speaks the decision stream of the CrowdSec Local API.
type fakeLAPI struct {
	mu        sync.Mutex
	key       string
	newDec    []map[string]any
	deleted   []map[string]any
	lastPull  time.Time
	unauthReq int
}

func (f *fakeLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Api-Key") != f.key {
		f.mu.Lock()
		f.unauthReq++
		f.mu.Unlock()
		http.Error(w, `{"message":"access forbidden"}`, http.StatusForbidden)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/decisions/stream") {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastPull = time.Now()
	out := map[string]any{"new": f.newDec, "deleted": f.deleted}
	f.newDec, f.deleted = nil, nil
	json.NewEncoder(w).Encode(out)
}

func decision(ip string) map[string]any {
	return map[string]any{"duration": "3h59m", "id": 1, "origin": "cscli", "scenario": "manual 'ban' from 'test'", "scope": "Ip", "type": "ban", "value": ip}
}

// Acceptance D2: an IP banned in CrowdSec gets 403 with block reason
// "crowdsec"; once the decision is deleted it gets 200 again. Never-ban
// networks are not asked at all.
func TestIntegrationCrowdSecBouncer(t *testing.T) {
	bin := os.Getenv("CEV_CADDY_CROWDSEC")
	if bin == "" {
		t.Skip("CEV_CADDY_CROWDSEC nicht gesetzt")
	}
	lapi := &fakeLAPI{key: "test-bouncer-key", newDec: []map[string]any{decision("127.0.0.1")}}
	lsrv := httptest.NewServer(lapi)
	defer lsrv.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer backend.Close()
	t.Setenv("CROWDSEC_API_KEY", lapi.key)

	dir := t.TempDir()
	port, port2 := freePort(t), freePort(t)
	opt := Options{Caps: Caps{CrowdSec: true}, AccessLog: filepath.Join(dir, "access.log"),
		Global: Global{CrowdSec: CrowdSec{Enabled: true, APIURL: lsrv.URL}}}
	opt.Global.Normalize()
	site := func(id string, p int) Site {
		s := Site{ID: id, Domains: []string{fmt.Sprintf(":%d", p)}, Mode: ModeProxy, Upstreams: []string{strings.TrimPrefix(backend.URL, "http://")}, TLS: TLSOff, Enabled: true}
		s.Normalize()
		return s
	}
	optNB := opt
	optNB.NeverBan = []string{"127.0.0.0/8"}
	// One caddy, two sites: a plain one and one rendered with 127/8 as never-ban.
	global := strings.Replace(RenderGlobal(opt), "ticker_interval 15s", "ticker_interval 2s", 1) // same path, shorter wait
	cfg := "{\n\tadmin off\n\tskip_install_trust\n" + indentGlobal(global) + "}\n\n" + RenderWith(site("a", port), nil, opt) + "\n" + RenderWith(site("b", port2), nil, optNB)
	base := startCaddyRaw(t, bin, dir, cfg, port)
	base2 := fmt.Sprintf("http://127.0.0.1:%d", port2)
	get := func(u string) int {
		resp, err := http.Get(u + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// The bouncer pulls at start; wait for the ban to arrive.
	deadline := time.Now().Add(20 * time.Second)
	for get(base) != 403 {
		if time.Now().After(deadline) {
			t.Fatal("Sperre kommt nicht an")
		}
		time.Sleep(300 * time.Millisecond)
	}
	if got := get(base2); got != 200 {
		t.Errorf("Never-Ban-Site: %d, erwartet 200", got)
	}
	lapi.mu.Lock()
	lapi.deleted = []map[string]any{decision("127.0.0.1")}
	lapi.mu.Unlock()
	deadline = time.Now().Add(40 * time.Second)
	for get(base) != 200 {
		if time.Now().After(deadline) {
			t.Fatal("Sperre wird nach dem Löschen nicht aufgehoben")
		}
		time.Sleep(500 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	raw, _ := os.ReadFile(opt.AccessLog)
	var blocked, passed int
	for _, l := range strings.Split(string(raw), "\n") {
		if e, ok := accesslog.Parse([]byte(l)); ok {
			switch {
			case e.Status == 403 && e.Block == accesslog.BlockCrowdSec:
				blocked++
			case e.Status == 200 && e.Block == "":
				passed++
			case e.Status == 403:
				t.Errorf("403 ohne Grund crowdsec: %s", l)
			}
		}
	}
	if blocked == 0 || passed == 0 {
		t.Errorf("Log: %d gesperrt mit Grund crowdsec, %d durchgelassen:\n%s", blocked, passed, tailStr(string(raw), 2000))
	}
}

func indentGlobal(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		b.WriteString("\t" + l + "\n")
	}
	return b.String()
}

// startCaddyRaw runs a complete Caddyfile (with its own global block).
func startCaddyRaw(t *testing.T, bin, dir, caddyfile string, port int) string {
	t.Helper()
	return startCaddy(t, bin, dir, "\x00"+caddyfile, port)
}
