package caddyctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddyevolved/internal/cmdx"
)

// TestVersion parses the shapes caddy actually prints. The output changed between
// releases and a custom build appends "+unknown", so a parser that assumes one
// prefix breaks on the next build.
func TestVersion(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		{name: "caddy 2.11 mit Modul-Hash", out: "v2.11.7 h1:yj0Y4fYZGPkSvibBJ1sTWE33xC0fxztVyXEW5iIdUT4=\n", want: "2.11.7"},
		{name: "aeltere Ausgabe", out: "Caddy version v2.11.4 h1:abc=\n", want: "2.11.4"},
		{name: "Custom-Build", out: "v2.11.7+unknown\n", want: "2.11.7"},
		{name: "ohne v", out: "2.11.7 h1:abc=\n", want: "2.11.7"},
		{name: "Vorabversion", out: "v2.12.0-rc.1 h1:abc=\n", want: "2.12.0-rc.1"},
		{name: "mehrzeilig", out: "Caddy\nv2.11.7 h1:x=\n", want: "2.11.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			runner := cmdx.NewFake().Outputs("caddy --version", c.out)
			got, err := New("caddy", runner).Version(context.Background())
			if err != nil {
				t.Fatalf("Version: %v", err)
			}
			if got != c.want {
				t.Errorf("Version = %q, wollen %q (aus %q)", got, c.want, c.out)
			}
		})
	}
}

func TestVersionRejectsGarbage(t *testing.T) {
	runner := cmdx.NewFake().Outputs("caddy --version", "no version here\n")
	if _, err := New("caddy", runner).Version(context.Background()); err == nil {
		t.Fatal("Ausgabe ohne Versionsfeld muss fehlschlagen, nicht als leerer String durchgehen")
	}
}

func TestAdminURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{in: "", want: "http://localhost:2019"},
		{in: "localhost:2019", want: "http://localhost:2019"},
		{in: "0.0.0.0:2020", want: "http://127.0.0.1:2020"},
		{in: ":2021", want: "http://127.0.0.1:2021"},
		{in: "127.0.0.1:0", want: "http://127.0.0.1"},
	}
	for _, c := range cases {
		if got := AdminURL(c.in); got != c.want {
			t.Errorf("AdminURL(%q) = %q, wollen %q", c.in, got, c.want)
		}
	}
}

func TestStartArgs(t *testing.T) {
	got := StartArgs("/etc/caddy/Caddyfile")
	want := "run --config /etc/caddy/Caddyfile"
	line := strings.Join(got, " ")
	if line != want {
		t.Errorf("StartArgs = %q, wollen %q", line, want)
	}
}

// TestHasPackage matches catalog module paths against list-modules --packages,
// including a package line that names a sub-package of the module path.
func TestHasPackage(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "caddy")
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	out := "http.handlers.waf github.com/corazawaf/coraza-caddy/v2\n" +
		"http.handlers.rate_limit github.com/mholt/caddy-ratelimit\n" +
		"http.handlers.defender pkg.jsn.cam/caddy-defender/plugin\n\n" +
		"  Non-standard modules: 3\n"
	c := New(bin, cmdx.NewFake().Outputs(bin+" list-modules --packages --skip-standard", out))
	for path, want := range map[string]bool{
		"github.com/corazawaf/coraza-caddy/v2": true,
		"github.com/mholt/caddy-ratelimit":     true,
		"pkg.jsn.cam/caddy-defender":           true,
		"github.com/mholt/caddy-l4":            false,
	} {
		got, err := c.HasPackage(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("HasPackage(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestEnvFileReachesEverySubprocess(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	if err := os.WriteFile(env, []byte("CF_API_TOKEN=tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte(":80\n"), 0o644)
	runner := cmdx.NewFake()
	c := New("caddy", runner)
	c.EnvFile = env
	ctx := context.Background()
	c.Validate(ctx, cfg, "")
	c.Reload(ctx, cfg)
	c.Fmt(ctx, []byte(":80"))
	if len(runner.Calls) != 3 {
		t.Fatalf("Aufrufe = %d", len(runner.Calls))
	}
	for _, call := range runner.Calls {
		found := false
		for _, e := range call.Env {
			if e == "CF_API_TOKEN=tok" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s ohne CF_API_TOKEN: %v", call.Line(), call.Env)
		}
	}
}

func TestMissingEnvGetsReadableError(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	os.WriteFile(env, []byte("SET=1\n"), 0o600)
	sites := filepath.Join(dir, "sites")
	os.MkdirAll(sites, 0o755)
	os.WriteFile(filepath.Join(sites, "a.caddy"), []byte("a.example.com {\n\ttls {\n\t\tdns cloudflare {env.CF_API_TOKEN}\n\t}\n}\n"), 0o644)
	cfg := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cfg, []byte("{\n\temail {env.SET}\n}\nimport "+filepath.ToSlash(sites)+"/*.caddy\n"), 0o644)
	runner := cmdx.NewFake().Script("caddy validate --config "+cfg+" --adapter caddyfile", "API token '' appears invalid", os.ErrInvalid)
	c := New("caddy", runner)
	c.EnvFile = env
	_, err := c.Validate(context.Background(), cfg, "")
	if err == nil || !strings.Contains(err.Error(), "Variable CF_API_TOKEN ist für caddyEvolved nicht gesetzt ("+env+")") {
		t.Fatalf("Fehler = %v", err)
	}
	if strings.Contains(err.Error(), "SET ") {
		t.Errorf("gesetzte Variable gemeldet: %v", err)
	}
}
