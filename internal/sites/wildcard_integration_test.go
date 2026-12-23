//go:build integration

package sites

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Sites below a wildcard get no certificate of their own. The DNS challenge
// cannot run here, so caddy's internal CA issues instead.
func TestIntegrationWildcard(t *testing.T) {
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			dir := t.TempDir()
			o := wildcardOptions()
			list := []Site{
				{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: TLSAuto, Enabled: true},
				{ID: "b", Domains: []string{"b.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: TLSInternal, Enabled: true},
				{ID: "c", Domains: []string{"example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: TLSAuto, Enabled: true},
			}
			var cfg strings.Builder
			cfg.WriteString("{\n\tadmin off\n\tlocal_certs\n\tskip_install_trust\n\thttp_port 18080\n\thttps_port 18443\n}\n")
			wc := RenderWildcards(o, list)
			start, end := strings.Index(wc, "\ttls {"), strings.Index(wc, "\tabort")
			cfg.WriteString(wc[:start] + "\ttls internal\n" + wc[end:])
			for _, s := range list {
				cfg.WriteString(RenderWith(s, nil, o))
			}
			file := filepath.Join(dir, "Caddyfile")
			os.WriteFile(file, []byte(cfg.String()), 0o644)
			cmd := exec.Command(bin, "run", "--config", file, "--adapter", "caddyfile")
			cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			certs := func() string {
				f, _ := filepath.Glob(filepath.Join(dir, "data/caddy/certificates/local/*/*.crt"))
				for i := range f {
					f[i] = filepath.Base(f[i])
				}
				return strings.Join(f, " ")
			}
			for i := 0; i < 50 && strings.Count(certs(), ".crt") < 2; i++ {
				time.Sleep(100 * time.Millisecond)
			}
			time.Sleep(time.Second) // time for certificates that should not come
			if got := certs(); got != "example.com.crt wildcard_.example.com.crt" {
				t.Errorf("Zertifikate: %s", got)
			}
			// The real block with the DNS challenge is valid too.
			os.WriteFile(file, []byte("{\n\tadmin off\n}\n"+wc), 0o644)
			v := exec.Command(bin, "validate", "--config", file, "--adapter", "caddyfile")
			v.Env = append(cmd.Env, "CF_API_TOKEN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			if out, err := v.CombinedOutput(); err != nil {
				t.Errorf("validate: %v\n%s", err, out)
			}
		})
	}
}
