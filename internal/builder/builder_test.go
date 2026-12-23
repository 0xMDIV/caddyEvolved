package builder

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchemaRetry(t *testing.T) {
	const conflict = "github.com/corazawaf/coraza/v3@v3.8.2/internal/operators/validate_schema.go:175:27: schema.GetUnresolvedReferenceURIs undefined"
	failure := errors.New("compilation failed")
	for _, tc := range []struct {
		line, arg string
		retry     bool
	}{
		{conflict, "build", true},
		{conflict, "github.com/kaptinlin/jsonschema@v0.7.7", false},
		{"unrelated error", "build", false},
		{strings.ReplaceAll(conflict, "v3.8.2", "v3.9.0"), "build", false},
	} {
		calls := 0
		err := buildWithSchemaRetry(t.Context(), []string{tc.arg}, func(string) {}, func(args []string, log func(string)) error {
			calls++
			if calls == 1 {
				log(tc.line)
				return failure
			}
			if !tc.retry || calls != 2 || strings.Join(args, " ") != "build --replace github.com/kaptinlin/jsonschema=github.com/kaptinlin/jsonschema@v0.4.6" {
				t.Fatalf("unexpected retry: %v", args)
			}
			return nil
		})
		if (err == nil) != tc.retry {
			t.Fatalf("retry=%v: %v", tc.retry, err)
		}
	}
}

func TestParseModules(t *testing.T) {
	out := `dns.providers.cloudflare v0.2.1 github.com/caddy-dns/cloudflare
http.handlers.rate_limit v0.1.0 github.com/mholt/caddy-ratelimit

  Standard modules: 120

  Non-standard modules: 2

  Unknown modules: 0
`
	mods := ParseModules(out)
	if len(mods) != 2 {
		t.Fatalf("got %d modules: %+v", len(mods), mods)
	}
	if mods[0].ID != "dns.providers.cloudflare" || mods[0].Package != "github.com/caddy-dns/cloudflare" || mods[0].Version != "v0.2.1" {
		t.Errorf("parsed %+v", mods[0])
	}
	if !HasPackage(mods, "github.com/caddy-dns/cloudflare") {
		t.Error("cloudflare nicht erkannt")
	}
	if HasPackage(mods, "github.com/caddy-dns/cloud") {
		t.Error("Präfix ohne / darf nicht matchen")
	}
	if !HasPackage(mods, "github.com/mholt/caddy-ratelimit/sub") {
		t.Error("Unterpaket eines Moduls nicht erkannt")
	}
}

func TestExtractRefusesTraversal(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "a.tar.gz")
	f, _ := os.Create(archive)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := []byte("x")
	tw.WriteHeader(&tar.Header{Name: "go/../../evil", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	tw.Write(body)
	tw.Close()
	gz.Close()
	f.Close()
	if err := extractTarGz(archive, filepath.Join(dir, "out"), "go/"); err == nil {
		t.Fatal("Pfad außerhalb des Ziels wurde entpackt")
	}
}

func TestExtractStripsPrefix(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "a.tar.gz")
	f, _ := os.Create(archive)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "go/", Mode: 0o755, Typeflag: tar.TypeDir})
	tw.WriteHeader(&tar.Header{Name: "go/bin/go", Mode: 0o755, Size: 2, Typeflag: tar.TypeReg})
	tw.Write([]byte("hi"))
	tw.Close()
	gz.Close()
	f.Close()
	out := filepath.Join(dir, "out")
	if err := extractTarGz(archive, out, "go/"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(out, "bin", "go")); err != nil || string(data) != "hi" {
		t.Fatalf("bin/go: %q %v", data, err)
	}
}

func TestDeleteRefusesActive(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir(), CaddyBin: filepath.Join(t.TempDir(), "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	b := &Build{ID: "b1", Status: StatusSucceeded, Active: true}
	os.MkdirAll(m.buildDir("b1"), 0o750)
	m.builds["b1"] = b
	if err := m.Delete("b1"); err == nil {
		t.Fatal("aktiver Build gelöscht")
	}
}

func TestActivateRefusesFailedWAFSelfTest(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir(), CaddyBin: filepath.Join(t.TempDir(), "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	m.builds["b1"] = &Build{ID: "b1", Status: StatusSucceeded, ValidateOK: true, WAFTest: "failed", WAFTestError: "vault: GET / → 403 (Regel 911100)"}
	_, err = m.Activate(t.Context(), "b1", Hooks{})
	if err == nil || !strings.Contains(err.Error(), "911100") {
		t.Fatalf("Aktivierung trotz fehlgeschlagenem WAF-Selbsttest: %v", err)
	}
}

func TestPinVersions(t *testing.T) {
	installed := ParseModules("http.handlers.waf v2.1.0 github.com/corazawaf/coraza-caddy/v2\nhttp.handlers.rate_limit (devel) github.com/mholt/caddy-ratelimit\n")
	out, pinned := PinVersions([]string{"github.com/corazawaf/coraza-caddy/v2", "github.com/mholt/caddy-ratelimit", "github.com/x/y@v1.0.0", "github.com/new/plugin"}, installed)
	want := []string{"github.com/corazawaf/coraza-caddy/v2@v2.1.0", "github.com/mholt/caddy-ratelimit", "github.com/x/y@v1.0.0", "github.com/new/plugin"}
	if strings.Join(out, " ") != strings.Join(want, " ") || len(pinned) != 1 {
		t.Fatalf("%v %v", out, pinned)
	}
}

// Acceptance D11: a build whose binary lacks a requested module (here a
// wrong module path) fails the check and cannot be activated.
func TestVerifyRefusesMissingModule(t *testing.T) {
	m, err := New(Config{Dir: t.TempDir(), CaddyBin: filepath.Join(t.TempDir(), "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	m.builds["b1"] = &Build{ID: "b1", Status: StatusVerifying, Modules: []string{"github.com/corazawaf/coraza-caddy/v2", "github.com/does-not/exist-caddy@v1.0.0"}}
	os.MkdirAll(m.buildDir("b1"), 0o750)
	script := "#!/bin/sh\ncase \"$1\" in\nversion) echo v2.11.7;;\nlist-modules) echo 'http.handlers.waf v2.1.0 github.com/corazawaf/coraza-caddy/v2';;\nesac\n"
	if err := os.WriteFile(m.binaryPath("b1"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	err = m.verify(t.Context(), "b1", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "github.com/does-not/exist-caddy") || strings.Contains(err.Error(), "coraza") {
		t.Fatalf("fehlendes Modul nicht erkannt: %v", err)
	}
}
