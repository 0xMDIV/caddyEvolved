package sites

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte("{\n\tadmin localhost:2019\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return New(filepath.Join(dir, "sites.json"), filepath.Join(dir, "sites"), cf), cf
}

func ok(context.Context) (string, error) { return "Valid configuration", nil }

func TestRenderProxy(t *testing.T) {
	s := Site{ID: "app", Domains: []string{"app.example.com"}, Upstreams: []string{"10.0.0.5:8080"}, Compress: true, Enabled: true}
	s.Normalize()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	got := Render(s)
	for _, want := range []string{"app.example.com {", "encode zstd gzip", "reverse_proxy 10.0.0.5:8080\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("fehlt %q in\n%s", want, got)
		}
	}
}

func TestRenderOptions(t *testing.T) {
	s := Site{ID: "x", Domains: []string{"x.lan"}, TLS: TLSOff, Upstreams: []string{"a:1", "b:1"}, LBPolicy: "least_conn", UpstreamInsecure: true}
	s.Normalize()
	got := Render(s)
	for _, want := range []string{"http://x.lan {", "reverse_proxy a:1 b:1 {", "lb_policy least_conn", "tls_insecure_skip_verify"} {
		if !strings.Contains(got, want) {
			t.Errorf("fehlt %q in\n%s", want, got)
		}
	}
}

func TestValidateRejectsInjection(t *testing.T) {
	cases := []Site{
		{ID: "a", Domains: []string{"a.com {\n respond hi"}, Upstreams: []string{"x:1"}},
		{ID: "a", Domains: []string{"a.com"}, Upstreams: []string{"x:1\nimport /etc/passwd"}},
		{ID: "a", Domains: []string{"a.com"}, Upstreams: []string{"x:1"}, LBPolicy: "first }"},
		{ID: "a", Domains: []string{"a.com"}, Upstreams: []string{"x:1"}, Extra: "}"},
		{ID: "a", Domains: []string{"a.com"}, Mode: ModeRedirect, RedirectTo: "https://b.com {"},
		{ID: "../x", Domains: []string{"a.com"}, Upstreams: []string{"x:1"}},
	}
	for i, c := range cases {
		c.Normalize()
		if err := c.Validate(); err == nil {
			t.Errorf("Fall %d: hätte abgelehnt werden müssen: %+v", i, c)
		}
	}
}

func TestUpsertWritesSnippetAndImport(t *testing.T) {
	m, cf := newTestManager(t)
	ctx := context.Background()
	s, err := m.Upsert(ctx, Site{Domains: []string{"Cloud.Example.com"}, Upstreams: []string{"10.0.0.2:80"}, Enabled: true}, true, ok)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != "cloud-example-com" {
		t.Errorf("id = %q", s.ID)
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), s.ID+".caddy")); err != nil {
		t.Errorf("Snippet fehlt: %v", err)
	}
	main, _ := os.ReadFile(cf)
	if !HasImport(string(main), m.ImportLine()) {
		t.Errorf("Import fehlt:\n%s", main)
	}
	// Idempotent: a second change must not add a second import line.
	if _, err := m.SetEnabled(ctx, s.ID, false, ok); err != nil {
		t.Fatal(err)
	}
	main, _ = os.ReadFile(cf)
	if n := strings.Count(string(main), m.ImportLine()); n != 1 {
		t.Errorf("Import %d-mal vorhanden", n)
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), s.ID+".caddy")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("deaktivierte Site hat noch ein Snippet")
	}
}

func TestCommitFailureRestores(t *testing.T) {
	m, cf := newTestManager(t)
	ctx := context.Background()
	first, err := m.Upsert(ctx, Site{ID: "one", Domains: []string{"one.lan"}, Upstreams: []string{"a:1"}, Enabled: true}, true, ok)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(m.Dir(), "one.caddy"))
	mainBefore, _ := os.ReadFile(cf)

	reject := func(context.Context) (string, error) { return "Error: bad", errors.New("exit 1") }
	changed := first
	changed.Upstreams = []string{"b:2"}
	_, err = m.Upsert(ctx, changed, false, reject)
	var inv *ErrInvalid
	if !errors.As(err, &inv) || inv.Output != "Error: bad" {
		t.Fatalf("err = %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(m.Dir(), "one.caddy"))
	if string(after) != string(before) {
		t.Errorf("Snippet nicht wiederhergestellt:\n%s", after)
	}
	mainAfter, _ := os.ReadFile(cf)
	if string(mainAfter) != string(mainBefore) {
		t.Errorf("Caddyfile verändert")
	}
	got, _ := m.Get("one")
	if got.Upstreams[0] != "a:1" {
		t.Errorf("sites.json nicht wiederhergestellt: %v", got.Upstreams)
	}
	if _, err := m.Upsert(ctx, Site{ID: "two", Domains: []string{"two.lan"}, Upstreams: []string{"c:3"}, Enabled: true}, true, reject); err == nil {
		t.Fatal("abgelehnte Site angelegt")
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), "two.caddy")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("abgelehnte Site hinterlässt Snippet")
	}
}

func TestDuplicateDomainRefused(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Upsert(ctx, Site{ID: "a", Domains: []string{"x.lan"}, Upstreams: []string{"a:1"}, Enabled: true}, true, ok); err != nil {
		t.Fatal(err)
	}
	_, err := m.Upsert(ctx, Site{ID: "b", Domains: []string{"X.lan"}, Upstreams: []string{"a:1"}, Enabled: true}, true, ok)
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("doppelte Domain nicht abgelehnt: %v", err)
	}
}

// TestUpstreamSchemeBecomesToggle: a pasted URL ends up as host:port plus the
// TLS switch, which is what the UI shows and what caddy accepts.
func TestUpstreamSchemeBecomesToggle(t *testing.T) {
	s := Site{ID: "pve", Domains: []string{"pve.example.com"}, Upstreams: []string{"https://192.168.10.132:8006/"}}
	s.Normalize()
	if s.Upstreams[0] != "192.168.10.132:8006" || !s.UpstreamTLS {
		t.Fatalf("got %v tls=%v", s.Upstreams, s.UpstreamTLS)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	out := Render(s)
	if !strings.Contains(out, "reverse_proxy 192.168.10.132:8006") || !strings.Contains(out, "tls\n") {
		t.Fatalf("render:\n%s", out)
	}

	p := Site{Domains: []string{"a.example.com"}, Upstreams: []string{"http://10.0.0.5:8080"}}
	p.Normalize()
	if p.Upstreams[0] != "10.0.0.5:8080" || p.UpstreamTLS {
		t.Fatalf("http: got %v tls=%v", p.Upstreams, p.UpstreamTLS)
	}

	// "skip verify" alone implies TLS, otherwise the option would be dead.
	q := Site{Domains: []string{"b.example.com"}, Upstreams: []string{"10.0.0.6:8443"}, UpstreamInsecure: true}
	q.Normalize()
	if !q.UpstreamTLS {
		t.Fatal("insecure without tls")
	}

	r := Site{ID: "c", Domains: []string{"c.example.com"}, Upstreams: []string{"10.0.0.7:80/app"}}
	r.Normalize()
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "Pfad") {
		t.Fatalf("path not explained: %v", err)
	}
}

func TestRenderLogRoll(t *testing.T) {
	def := renderLog("/var/log/caddy/access.log", LogRoll{})
	if !strings.Contains(def, "roll_size 50MiB") || !strings.Contains(def, "roll_keep 5") || strings.Contains(def, "roll_uncompressed") {
		t.Fatalf("default:\n%s", def)
	}
	custom := renderLog("/x.log", LogRoll{SizeMB: 10, Keep: 20, KeepDays: 14, Uncompressed: true, LocalTime: true})
	for _, want := range []string{"roll_size 10MiB", "roll_keep 20", "roll_keep_for 336h", "roll_uncompressed", "roll_local_time"} {
		if !strings.Contains(custom, want) {
			t.Errorf("missing %q in:\n%s", want, custom)
		}
	}
	daily := renderLog("/x.log", LogRoll{Keep: 5, KeepDays: 14, Daily: true})
	for _, want := range []string{"roll_interval 24h", "roll_keep 19", "roll_keep_for 336h"} {
		if !strings.Contains(daily, want) {
			t.Errorf("%q fehlt:\n%s", want, daily)
		}
	}
	for v, want := range map[string]bool{"v2.11.7 h1:x": true, "2.12.0": true, "v2.10.2": false, "": false, "v3.0.0": true} {
		if HasDailyRoll(v) != want {
			t.Errorf("HasDailyRoll(%q) != %v", v, want)
		}
	}
	off := renderLog("/x.log", LogRoll{Disabled: true, SizeMB: 10})
	if !strings.Contains(off, "roll_disabled") || strings.Contains(off, "roll_size") {
		t.Fatalf("disabled:\n%s", off)
	}
}

func TestRenderLogRedacts(t *testing.T) {
	out := renderLog("/x.log", LogRoll{RedactParams: []string{"mytok"}})
	for _, want := range []string{"format filter {", "wrap json", "request>uri regexp `", "mytok", "request>headers>X-Api-Key regexp", "${1}${2}******"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "format json") {
		t.Errorf("plain json format left in:\n%s", out)
	}
}
