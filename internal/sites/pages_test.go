package sites

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestErrorPagesFileFollowsOption(t *testing.T) {
	dir := t.TempDir()
	m := New(filepath.Join(dir, "sites.json"), filepath.Join(dir, "sites"), filepath.Join(dir, "Caddyfile"))
	m.SetOptions(Options{Global: Global{ErrorPages: true}})
	if err := m.Sync(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.ErrorPagesFile()); err != nil || m.NeedsSync() {
		t.Fatalf("%v", err)
	}
	m.SetOptions(Options{})
	if !m.NeedsSync() {
		t.Error("NeedsSync übersieht die Datei")
	}
	m.Sync(t.Context(), nil)
	if _, err := os.Stat(m.ErrorPagesFile()); !os.IsNotExist(err) {
		t.Error("Datei bleibt liegen")
	}
}

func TestPagesOnlyWhenWanted(t *testing.T) {
	s := Site{ID: "a", Domains: []string{"a.example.com"}, Mode: ModeProxy, Upstreams: []string{"127.0.0.1:1"}, Enabled: true}
	opt := Options{Global: Global{ErrorPages: true}, ErrorPagesPath: "/x/e.inc"}
	has := func(s Site, o Options) bool { return strings.Contains(RenderWith(s, nil, o), "handle_errors") }
	if !has(s, opt) || has(s, Options{ErrorPagesPath: "/x/e.inc"}) {
		t.Error("Schalter wirkt nicht")
	}
	off, own := s, s
	off.NoErrorPages = true
	own.Extra = "handle_errors {\n\trespond x\n}"
	if has(off, opt) || strings.Count(RenderWith(own, nil, opt), "handle_errors") != 1 {
		t.Error("Ausnahme wirkt nicht")
	}
}

func TestMaintenanceDueAndText(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		m    *Maintenance
		want bool
	}{{nil, false}, {&Maintenance{Enabled: true}, false}, {&Maintenance{Enabled: true, Until: now.Add(-time.Second)}, true},
		{&Maintenance{Enabled: true, Until: now.Add(time.Minute)}, false}, {&Maintenance{Until: now.Add(-time.Second)}, false}} {
		if c.m.Due(now) != c.want {
			t.Errorf("%+v", c.m)
		}
	}
	if got := pageText("a\"b\\{env.X}\n`c`"); strings.ContainsAny(got, "\"\\{}`\n") {
		t.Errorf("%q", got)
	}
	s := Site{Maintenance: &Maintenance{}}
	if s.Normalize(); s.Maintenance != nil {
		t.Error("leerer Block bleibt stehen")
	}
	s.Maintenance = &Maintenance{Text: strings.Repeat("ä", 501)}
	if len(s.Maintenance.validate()) == 0 {
		t.Error("zu langer Text angenommen")
	}
}
