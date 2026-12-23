package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/backup"
	"caddyevolved/internal/config"
)

func TestOfflineVersionRollback(t *testing.T) {
	root := t.TempDir()
	p := config.NewPaths(root)
	set := func(name, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cert := filepath.Join(p.CaddyStorage, "certificates", "test.key")
	future := filepath.Join(p.Etc, "future", "agent.json")
	set(p.EnvFile, "TOKEN=previous")
	set(p.Caddyfile, "old")
	set(cert, "old key")
	var archive, stdout, stderr bytes.Buffer
	pass := "test password"
	t.Setenv("CADDYEVOLVED_BACKUP_PASSPHRASE", pass)
	if _, err := backup.Create(p, &archive, backup.Options{Version: "v0.22.1-test", Certs: true, Passphrase: pass}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "before.cevbak")
	set(file, archive.String())
	set(p.EnvFile, "TOKEN=new")
	set(cert, "new key")
	set(future, "{}")
	set(filepath.Join(p.CaddyEtc, "unmanaged"), "keep")
	args := []string{"--root", root, "--offline", "--certs", "--exact", "--yes", file}
	if err := cmdRestore(t.Context(), append([]string{"--verify"}, args...), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "Warnung") {
		t.Fatal(stderr.String())
	}
	if _, err := os.Stat(future); err != nil {
		t.Fatal(err)
	}
	if err := cmdRestore(t.Context(), args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(future); !os.IsNotExist(err) {
		t.Fatal("future configuration survived")
	}
	for name, want := range map[string]string{p.EnvFile: "TOKEN=previous", cert: "old key", filepath.Join(p.CaddyEtc, "unmanaged"): "keep"} {
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Fatalf("%s: %s %v", name, got, err)
		}
	}
	copies, _ := filepath.Glob(filepath.Join(p.StateDir, "backups", "pre-restore-*"))
	if len(copies) != 1 {
		t.Fatal(copies)
	}
	data, err := os.ReadFile(copies[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(p, data, "", backup.RestoreOptions{Exact: true, Certs: true}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(future); err != nil || string(got) != "{}" {
		t.Fatal("safety copy incomplete")
	}
}
