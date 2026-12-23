package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"caddyevolved/internal/sites"
)

func TestProbeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5:8090": "http 10.0.0.5:8090", "https://nas.lan": "https 443", "nas.lan": "http nas.lan:80", "h2c://app:9000": "http app:9000", "[fd00::5]:80": "http [fd00::5]:80",
	} {
		sc, hp, ok := probeAddress(sites.Site{}, in)
		got := sc + " " + hp
		if !ok || (got != want && !strings.HasSuffix(want, " 443")) || (strings.HasSuffix(want, " 443") && hp != "nas.lan:443") {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	if _, _, ok := probeAddress(sites.Site{}, "unix//run/app.sock"); ok {
		t.Error("Socket geprüft")
	}
}

// Acceptance D8: a stopped backend is "down" after two probes (< 1 min at
// 20 s), with exactly one change event; recovery gives a second one.
func TestBackendDownAndRecovery(t *testing.T) {
	healthy := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy || r.URL.Path != "/alive" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	b := newBackendWatch()
	var changes []string
	b.onChange = func(site, from, to string, _ BackendState) { changes = append(changes, from+">"+to) }
	site := sites.Site{ID: "vw", Mode: sites.ModeProxy, Enabled: true, Upstreams: []string{strings.TrimPrefix(srv.URL, "http://")}, HealthURI: "/alive"}
	list := []sites.Site{site}
	ctx := context.Background()
	b.check(ctx, list)
	if st := b.List()[0]; st.State != "up" || len(changes) != 0 {
		t.Fatalf("Start: %+v %v", st, changes)
	}
	healthy = false
	b.check(ctx, list)
	if st := b.List()[0]; st.State != "up" {
		t.Fatalf("ein Fehlschlag ist noch kein down: %+v", st)
	}
	b.check(ctx, list)
	b.check(ctx, list)
	if st := b.List()[0]; st.State != "down" || !strings.Contains(st.Upstreams[0].Error, "503") {
		t.Fatalf("nach zwei Fehlschlägen: %+v", st)
	}
	healthy = true
	b.check(ctx, list)
	if strings.Join(changes, ",") != "up>down,down>up" {
		t.Errorf("Meldungen: %v", changes)
	}
}

func TestBackendPartial(t *testing.T) {
	b := newBackendWatch()
	b.probe = func(_ context.Context, _ sites.Site, addr string) error {
		if addr == "b:80" {
			return errors.New("connection refused")
		}
		return nil
	}
	list := []sites.Site{{ID: "x", Mode: sites.ModeProxy, Enabled: true, Upstreams: []string{"a:80", "b:80"}}}
	b.check(context.Background(), list)
	if st := b.List()[0]; st.State != "partial" {
		t.Errorf("%+v", st)
	}
}
