package guests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuestLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guests.json")
	s := Open(path)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Changed()

	l, tok, err := s.Create("vault", "Oma", 4, true, 24*time.Hour)
	if err != nil || !s.Changed() || !s.Current().Links["vault"] {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), tok) {
		t.Error("Token steht in der Datei")
	}
	if _, err := s.Lookup("andere", tok); err == nil {
		t.Error("Link gilt für andere Site")
	}
	if _, err := s.Lookup("vault", tok); err != nil {
		t.Error(err) // looking does not use it up
	}
	g, err := s.Redeem("vault", tok, "198.51.100.7")
	if err != nil || g.Net != "198.51.100.7/32" {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := s.Redeem("vault", tok, "198.51.100.8"); err != ErrInvalid {
		t.Errorf("Einmal-Link zweimal: %v", err)
	}
	if a := Open(path).Current(); len(a.Nets["vault"]) != 1 || a.Links["vault"] {
		t.Errorf("nach Neustart: %+v", a)
	}
	s.Changed()
	now = now.Add(4*time.Hour + time.Second)
	if !s.Changed() || len(s.Current().Nets["vault"]) != 0 {
		t.Error("Zugang läuft nicht ab")
	}
	if _, grants := s.List(); len(grants) != 1 {
		t.Error("Protokoll fehlt")
	}

	_, multi, _ := s.Create("vault", "", 1, false, time.Hour)
	a, _ := s.Redeem("vault", multi, "2001:db8:1:2:aaaa::1")
	b, _ := s.Redeem("vault", multi, "2001:db8:1:2:bbbb::9")
	if a.ID != b.ID || a.Net != "2001:db8:1:2::/64" {
		t.Errorf("%+v %+v", a, b)
	}
	s.Redeem("vault", multi, "::ffff:203.0.113.5")
	if got := s.Current().Nets["vault"]; len(got) != 2 || got[1] != "203.0.113.5/32" {
		t.Errorf("%v", got)
	}
	links, _ := s.List()
	if links[0].Hash != "" || links[0].Uses != 2 {
		t.Errorf("%+v", links[0])
	}
	if ok, _ := s.Revoke(links[0].ID); !ok || len(s.Current().Nets) != 0 {
		t.Error("Widerruf beendet die Zugänge nicht")
	}
	if ok, _ := s.Revoke("fehlt"); ok {
		t.Error("unbekannte Kennung")
	}
	_ = l
}
