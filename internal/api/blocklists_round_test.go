package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"caddyevolved/internal/blocklists"
	"caddyevolved/internal/sites"
)

// D9: when fewer than 80 % of the due lists download, none is replaced.
func TestFirewallRoundQuorum(t *testing.T) {
	s, _ := presetServer(t)
	failing := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing[r.URL.Path] {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "45.155.205.%d\n185.220.101.%d\n", len(r.URL.Path), len(r.URL.Path))
	}))
	defer srv.Close()
	f := sites.Firewall{Enabled: true}
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("%sl%d", blocklists.CustomPrefix, i)
		f.CustomLists = append(f.CustomLists, sites.CustomList{ID: id, Name: id, URL: srv.URL + "/" + strings.Repeat("x", i+1)})
		f.Lists = append(f.Lists, id)
	}
	if err := s.ensureFirewallData(t.Context(), f, true); err != nil {
		t.Fatal(err)
	}
	before := blocklists.Load(s.listDir(), f.Lists)
	// Make the lists change, and let 2 of 5 fail: 60 % < 80 %.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/x" || r.URL.Path == "/xx" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "193.32.162.%d\n", len(r.URL.Path))
	})
	if err := s.ensureFirewallData(t.Context(), f, true); err == nil || !strings.Contains(err.Error(), "zurückgehalten") {
		t.Fatalf("Runde mit 60 %% Erfolg: %v", err)
	}
	after := blocklists.Load(s.listDir(), f.Lists)
	for _, id := range f.Lists {
		if strings.Join(after[id], " ") != strings.Join(before[id], " ") {
			t.Errorf("%s ersetzt trotz gescheiterter Runde: %v", id, after[id])
		}
		if blocklists.Stat(s.listDir(), []string{id})[id].Error == "" {
			t.Errorf("%s: Warnung fehlt", id)
		}
	}
	// 4 of 5 (80 %) is enough: the good ones are replaced.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/x" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "193.32.162.%d\n", len(r.URL.Path))
	})
	if err := s.ensureFirewallData(t.Context(), f, true); err != nil {
		t.Fatal(err)
	}
	if got := blocklists.Load(s.listDir(), []string{f.Lists[1]})[f.Lists[1]]; len(got) != 1 || got[0] != "193.32.162.3/32" {
		t.Errorf("Liste 2 nicht ersetzt: %v", got)
	}
}
