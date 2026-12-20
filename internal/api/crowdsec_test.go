package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/cmdx"
	"caddyevolved/internal/secrets"
)

const testKey = "Zk3vR9pQ2mL7xW4tY8nB1cD6"

func crowdsecTestHost(t *testing.T, run *cmdx.FakeRunner) crowdsecHost {
	return crowdsecHost{
		runner: run, etc: t.TempDir(), root: true,
		osRelease: map[string]string{"ID": "debian", "VERSION_CODENAME": "bookworm"},
		fetch: func(context.Context, string) ([]byte, error) {
			return []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"), nil
		},
	}
}

func TestCrowdSecSetupFresh(t *testing.T) {
	s, _ := presetServer(t)
	run := cmdx.NewFake().
		Script("sh -c command -v cscli", "", errors.New("exit 1")).
		Script("cscli bouncers list -o json", "", errors.New("no lapi")).
		Outputs("cscli bouncers add caddyevolved -o raw", testKey+"\n")
	s.Runner = run
	h := crowdsecTestHost(t, run)
	steps, err := s.crowdsecSetup(t.Context(), h)
	if err != nil {
		t.Fatalf("%v\n%+v", err, steps)
	}
	for _, want := range []string{"apt-get update", "apt-get install -y crowdsec", "cscli collections install crowdsecurity/caddy", "systemctl restart crowdsec", "cscli bouncers add caddyevolved -o raw"} {
		if !run.Called(want) {
			t.Errorf("nicht aufgerufen: %s", want)
		}
	}
	list, _ := os.ReadFile(filepath.Join(h.etc, "apt", "sources.list.d", "crowdsec_crowdsec.list"))
	if !strings.Contains(string(list), "https://packagecloud.io/crowdsec/crowdsec/debian/ bookworm main") || !strings.Contains(string(list), "signed-by=") {
		t.Errorf("Paketquelle: %s", list)
	}
	acq, _ := os.ReadFile(filepath.Join(h.etc, "crowdsec", "acquis.d", "caddyevolved.yaml"))
	if !strings.Contains(string(acq), s.Paths.AccessLog) || !strings.Contains(string(acq), "type: caddy") {
		t.Errorf("acquis: %s", acq)
	}
	if wl, _ := os.ReadFile(filepath.Join(h.etc, "crowdsec", "parsers", "s02-enrich", "caddyevolved-whitelist.yaml")); !strings.Contains(string(wl), "cidr:") {
		t.Errorf("Whitelist: %s", wl)
	}
	env, _ := secrets.New(s.Paths.EnvFile).Read()
	if env[crowdsecKeyEnv] != testKey {
		t.Errorf("Key nicht im env: %q", env[crowdsecKeyEnv])
	}
	if g := s.loadGlobal(); !g.CrowdSec.Enabled {
		t.Error("CrowdSec nicht eingeschaltet")
	}
	// The key never leaves the env file: not in the report, not in events.
	for _, st := range steps {
		if strings.Contains(st.Output, testKey) {
			t.Fatalf("Key im Bericht: %+v", st)
		}
	}
	ev, _ := os.ReadFile(filepath.Join(filepath.Dir(s.Paths.StateDir), "events.jsonl"))
	if strings.Contains(string(ev), testKey) {
		t.Fatal("Key im Ereignis-Log")
	}
	// Second run: engine present, bouncer registered, key kept.
	run2 := cmdx.NewFake().Outputs("cscli bouncers list -o json", `[{"name":"caddyevolved","last_pull":"2026-12-20T10:00:00Z","revoked":false}]`)
	h.runner = run2
	if _, err := s.crowdsecSetup(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	if run2.Called("apt-get install -y crowdsec") || run2.Called("cscli bouncers add caddyevolved -o raw") {
		t.Error("zweiter Lauf installiert oder registriert neu")
	}
}

func TestCrowdSecSetupBlocked(t *testing.T) {
	h := crowdsecTestHost(t, cmdx.NewFake())
	h.container = true
	if h.setupBlocker() == "" {
		t.Error("Container nicht erkannt")
	}
	h.container, h.root = false, false
	if h.setupBlocker() == "" {
		t.Error("ohne root erlaubt")
	}
	h.root, h.osRelease = true, map[string]string{"ID": "fedora", "VERSION_CODENAME": "x"}
	if h.setupBlocker() == "" {
		t.Error("Fedora erlaubt")
	}
	h.osRelease = map[string]string{"ID": "linuxmint", "ID_LIKE": "ubuntu debian", "VERSION_CODENAME": "wilma", "UBUNTU_CODENAME": "noble"}
	if d, c, err := h.aptDistro(); err != nil || d != "ubuntu" || c != "noble" {
		t.Errorf("Mint: %s %s %v", d, c, err)
	}
}

func TestParseActiveDecisions(t *testing.T) {
	in := "# HELP cs_active_decisions ...\ncs_active_decisions{action=\"ban\",origin=\"CAPI\",reason=\"http:scan\"} 14000\ncs_active_decisions{action=\"ban\",origin=\"crowdsec\",reason=\"x\"} 3\ncs_lapi_route_requests_total 5\n"
	if got := parseActiveDecisions(strings.NewReader(in)); got != 14003 {
		t.Errorf("%d", got)
	}
	if got := parseActiveDecisions(strings.NewReader("other 1\n")); got != -1 {
		t.Errorf("ohne Metrik: %d", got)
	}
}
