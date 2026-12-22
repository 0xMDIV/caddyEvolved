//go:build live

package builder

import (
	"os"
	"path/filepath"
	"testing"
)

// Installs govulncheck and scans a real caddy (CEV_CADDY_BIN).
func TestLiveVulnCheck(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(m.dir, "toolchain"), 0o755)
	if err := os.Symlink("/usr/local/go", m.goRoot()); err != nil {
		t.Fatal(err)
	}
	m.builds["x"] = &Build{ID: "x"}
	m.recordVulns(t.Context(), "x", os.Getenv("CEV_CADDY_BIN"), func(l string) { t.Log(l) })
	b := m.snapshot("x")
	if b.VulnCheck != VulnFound {
		t.Errorf("%s %s", b.VulnCheck, b.VulnError)
	}
}
