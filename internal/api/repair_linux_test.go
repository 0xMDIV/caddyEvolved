package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"caddyevolved/internal/config"
	"caddyevolved/internal/sites"
)

func TestRepairProcessDeath(t *testing.T) {
	if marker := os.Getenv("CEV_TEST_REPAIR_MARKER"); marker != "" {
		s, _ := presetServer(t)
		var reloaded bool
		before, err := s.Sites.Upsert(t.Context(), sites.Site{Enabled: true, Domains: []string{"test.example.org"}, Mode: "proxy", TLS: "auto", Upstreams: []string{"127.0.0.1:8080"}, UpstreamTLS: true, UpstreamInsecure: true}, true, s.siteCommit(&reloaded))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(s.appliedFile()), 0700); err != nil {
			t.Fatal(err)
		}
		// Block exactly between saving the site and publishing its undo record.
		if err := syscall.Mkfifo(s.appliedFile()+".tmp", 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(marker, []byte(s.Paths.Root), 0600); err != nil {
			t.Fatal(err)
		}
		after := before
		after.UpstreamInsecure = false
		_, err = s.commitDiagnosticRepair(t.Context(), before, after, "repair-unverified")
		t.Fatalf("expected blocked write, got %v", err)
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "root")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRepairProcessDeath$")
	cmd.Env = append(os.Environ(), "TMPDIR="+dir, "CEV_TEST_REPAIR_MARKER="+marker)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		root, _ := os.ReadFile(marker)
		if len(root) == 0 {
			continue
		}
		p := config.NewPaths(string(root))
		s := &Server{Paths: p, Sites: sites.New(p.SitesFile, p.SitesDir, p.Caddyfile)}
		list, err := s.Sites.List()
		if err != nil || len(list) != 1 || list[0].UpstreamInsecure {
			continue
		}
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		cmd.Wait()
		if err := os.Remove(s.appliedFile() + ".tmp"); err != nil {
			t.Fatal(err)
		}
		s.recoverRepairs()
		s.recoverRepairs()
		h := s.loadApplied()
		if len(h) != 1 || !h[0].SitesBefore[0].UpstreamInsecure || !sameJSONValue(h[0].SitesAfter[0], list[0]) {
			t.Fatal("missing or duplicate undo record")
		}
		return
	}
	t.Fatal("repair never reached the history write")
}
