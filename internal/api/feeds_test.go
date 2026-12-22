package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/cmdx"
	"caddyevolved/internal/sites"
)

// Acceptance D15: an own feed with 3 IPs is blocked after the sync; a
// broken feed URL keeps the old state and shows the error.
func TestFeedSyncAcceptance(t *testing.T) {
	s, _ := presetServer(t)
	body := "# eigener Feed\n45.155.205.11\n185.220.101.12\n193.32.162.13\n"
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	g := s.loadGlobal()
	g.Firewall = sites.Firewall{Enabled: true, Lists: []string{"eigene-test"},
		CustomLists: []sites.CustomList{{ID: "eigene-test", Name: "Test", URL: srv.URL, IntervalHours: 1, Level: "mittel"}}}
	g.Normalize()
	if _, err := s.applyGlobal(t.Context(), g, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureFirewallData(t.Context(), g.Firewall, true); err != nil {
		t.Fatal(err)
	}
	s.Sites.SetOptions(s.siteOptions())
	out := sites.RenderFirewall(s.siteOptions())
	for _, ip := range []string{"45.155.205.11", "185.220.101.12", "193.32.162.13"} {
		if !strings.Contains(out, ip) {
			t.Errorf("%s nicht in der Firewall:\n%s", ip, out)
		}
	}
	status, body = http.StatusNotFound, "weg"
	if err := s.ensureFirewallData(t.Context(), g.Firewall, true); err != nil {
		t.Fatalf("Fehler bei vorhandenem Stand ist kein Abbruch: %v", err)
	}
	if out := sites.RenderFirewall(s.siteOptions()); !strings.Contains(out, "193.32.162.13") {
		t.Error("alter Stand nach kaputter URL verloren")
	}
	if st := blocklists.Stat(s.listDir(), []string{"eigene-test"})["eigene-test"]; st.Error == "" || !strings.Contains(st.Error, "404") {
		t.Errorf("Status zeigt den Fehler nicht: %+v", st)
	}
}

func TestFeedIntervalExpiryAndColumn(t *testing.T) {
	s, _ := presetServer(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		fmt.Fprint(w, "id,ip,score\n1,45.155.205.11,100\n2,\"185.220.101.12\",90\n")
	}))
	defer srv.Close()
	f := sites.Firewall{Enabled: true, Lists: []string{"eigene-csv"},
		CustomLists: []sites.CustomList{{ID: "eigene-csv", Name: "CSV", URL: srv.URL, Column: 2, IntervalHours: 6, MaxAgeHours: 12}}}
	if err := s.ensureFirewallData(t.Context(), f, false); err != nil {
		t.Fatal(err)
	}
	if got := blocklists.Load(s.listDir(), f.Lists)["eigene-csv"]; len(got) != 2 {
		t.Fatalf("CSV-Spalte 2: %v", got)
	}
	// Not due again within its interval.
	s.ensureFirewallData(t.Context(), f, false)
	if hits != 1 {
		t.Errorf("vor Ablauf des Intervalls erneut geladen (%d)", hits)
	}
	// Older than the expiry: no longer rendered.
	old := time.Now().Add(-13 * time.Hour)
	os.Chtimes(filepath.Join(s.listDir(), "eigene-csv.txt"), old, old)
	if ids := s.firewallListIDs(f); len(ids) != 0 {
		t.Errorf("abgelaufene Liste noch aktiv: %v", ids)
	}
}

func TestFeedToCrowdSec(t *testing.T) {
	s, _ := presetServer(t)
	run := cmdx.NewFake()
	s.Runner = run
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "45.155.205.11\n45.155.206.0/24\n")
	}))
	defer srv.Close()
	f := sites.Firewall{Enabled: true, Lists: []string{"eigene-cs"},
		CustomLists: []sites.CustomList{{ID: "eigene-cs", Name: "CS", URL: srv.URL, Target: "crowdsec", IntervalHours: 4}}}
	if err := s.ensureFirewallData(t.Context(), f, true); err != nil {
		t.Fatal(err)
	}
	var scopes []string
	for _, c := range run.Calls {
		if c.Name == "cscli" && len(c.Args) > 1 && c.Args[1] == "import" {
			line := c.Line()
			if !strings.Contains(line, "--duration 8h") || !strings.Contains(line, "--reason caddyevolved-feed:eigene-cs") {
				t.Errorf("Import: %s", line)
			}
			for i, a := range c.Args {
				if a == "--scope" {
					scopes = append(scopes, c.Args[i+1])
				}
			}
		}
	}
	if len(scopes) != 2 {
		t.Errorf("Importe für ip und range erwartet: %v", scopes)
	}
	if ids := s.firewallListIDs(f); len(ids) != 0 {
		t.Errorf("CrowdSec-Feed in der Firewall: %v", ids)
	}
}
