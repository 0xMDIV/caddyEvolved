//go:build integration

package sites

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// integrationBins lists the caddy binaries to test against (CEV_CADDY_BINS,
// comma separated), e.g. builds with different coraza-caddy/CRS versions.
func integrationBins(t *testing.T) []string {
	v := os.Getenv("CEV_CADDY_BINS")
	if v == "" {
		t.Skip("CEV_CADDY_BINS nicht gesetzt")
	}
	return strings.Split(v, ",")
}

// TestIntegrationValidateGolden runs caddy validate over the typical sites
// with each binary. Geo matchers are left out: they need a real database.
func TestIntegrationValidateGolden(t *testing.T) {
	for _, bin := range integrationBins(t) {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			dir := t.TempDir()
			sitesDir := filepath.Join(dir, "sites")
			os.MkdirAll(sitesDir, 0o755)
			opt := goldenOptions()
			opt.Global.Firewall.BlockCountries = nil
			opt.Caps.Geo = false
			opt.AccessLog = filepath.Join(dir, "access.log")
			if v, err := exec.Command(bin, "version").Output(); err == nil {
				opt.Roll.KeepDays, opt.Roll.Daily = 14, HasDailyRoll(string(v))
			}
			opt.FirewallPath = filepath.Join(dir, "firewall.caddy")
			os.WriteFile(opt.FirewallPath, []byte(RenderFirewall(opt)), 0o644)
			for name, c := range goldenSites() {
				s := c.site
				s.Normalize()
				var acl *AccessList
				if c.acl != nil {
					a := *c.acl
					a.DenyCountries = nil
					a.Normalize()
					acl = &a
				}
				os.WriteFile(filepath.Join(sitesDir, name+".caddy"), []byte(RenderWith(s, acl, opt)), 0o644)
			}
			cfg := filepath.Join(dir, "Caddyfile")
			os.WriteFile(cfg, []byte("{\n\tadmin off\n\tskip_install_trust\n}\n\nimport "+filepath.ToSlash(sitesDir)+"/*.caddy\n"), 0o644)
			cmd := exec.Command(bin, "validate", "--config", cfg, "--adapter", "caddyfile")
			cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("validate: %v\n%s", err, out)
			}
			if strings.Contains(string(out), "not formatted") {
				t.Errorf("caddy meldet unformatierte Caddyfile:\n%s", out)
			}
		})
	}
}

// TestIntegrationSnippetsFormatted: caddy fmt must not change anything
// caddyEvolved writes (sites, firewall, global snippet).
func TestIntegrationSnippetsFormatted(t *testing.T) {
	bin := integrationBins(t)[0]
	opt := goldenOptions()
	files := map[string]string{"firewall": RenderFirewall(opt), "global": RenderGlobal(opt)}
	for name, c := range goldenSites() {
		s := c.site
		s.Normalize()
		var acl *AccessList
		if c.acl != nil {
			a := *c.acl
			a.Normalize()
			acl = &a
		}
		files[name] = RenderWith(s, acl, opt)
	}
	files["main"], _ = withGlobalImport("# Caddyfile – verwaltet von caddyEvolved\n\n{\n\tadmin localhost:2019\n}\n\nimport /etc/caddy/sites/*.caddy\n", "import /etc/caddy/caddyevolved-global.caddy")
	for name, content := range files {
		cmd := exec.Command(bin, "fmt", "-")
		cmd.Stdin = strings.NewReader(content)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: fmt: %v", name, err)
		}
		if string(out) != content {
			t.Errorf("%s: caddy fmt ändert die Datei\n--- erzeugt\n%s\n--- formatiert\n%s", name, content, out)
		}
	}
}
