package api

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"caddyevolved/internal/probe"
	"caddyevolved/internal/sites"
)

func TestDiagnosticPath(t *testing.T) {
	for _, path := range []string{"/webhook", "/app/WebHook-test/id", "/a%2fwebhook/id", "/%2577ebhook", "/health?token=x", "/%zz", "//host", "/a/%5Cwebhook"} {
		if _, ok := diagnosticPath(path); ok {
			t.Errorf("accepted %q", path)
		}
	}
	for _, path := range []string{"", "/", "/status/ready", "/health%20check"} {
		if got, ok := diagnosticPath(path); !ok || got == "" {
			t.Errorf("rejected %q", path)
		}
	}
}

func TestDiagnosticScheduleIsolation(t *testing.T) {
	now := time.Now()
	d := diagnosticReport{Last: now, Scope: "single", LastFull: now.Add(-time.Hour), Options: diagnosticOptions{Hours: 1, AI: true}}
	if !d.scheduled(now) || !d.automaticAI(now, false, true) {
		t.Fatal("single check postponed full scan or legacy opt-in lost")
	}
	for _, scheduledAI := range []bool{false, true} {
		for _, changeAI := range []bool{false, true} {
			d.Options.AI, d.Options.AIChanges = scheduledAI, &changeAI
			if d.automaticAI(now, true, false) != scheduledAI || d.automaticAI(now, false, true) != changeAI || d.automaticAI(now, true, true) != (changeAI || scheduledAI) {
				t.Fatal("AI trigger crossed consent boundary")
			}
		}
	}
	d.LastAI = now.Add(-59 * time.Minute)
	if d.automaticAI(now, true, true) {
		t.Fatal("quota exceeded")
	}
}

func TestRepairRegression(t *testing.T) {
	n := 0
	if repairRegressed(t.Context(), func() bool { n++; return n == 3 }, 0) {
		t.Fatal("transient failure caused rollback")
	}
	if !repairRegressed(t.Context(), func() bool { return false }, 0) {
		t.Fatal("missed persistent failure")
	}
}

func TestDiagnosticRepairAndRollback(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	before, err := s.Sites.Upsert(t.Context(), sites.Site{Enabled: true, Domains: []string{"test.example.org"}, Mode: "proxy", TLS: "auto", Upstreams: []string{"127.0.0.1:8080"}, UpstreamTLS: true, UpstreamInsecure: true}, true, s.siteCommit(&reloaded))
	if err != nil {
		t.Fatal(err)
	}
	after := before
	after.UpstreamInsecure = false
	rec, err := s.commitDiagnosticRepair(t.Context(), before, after, "repair-test")
	if err != nil {
		t.Fatal(err)
	}
	if rec.SitesAfter[0].UpstreamInsecure || len(s.loadApplied()) != 1 {
		t.Fatal("repair not recorded")
	}
	if _, err := s.commitDiagnosticRepair(t.Context(), before, after, "stale"); err == nil {
		t.Fatal("stale repair accepted")
	}
	if _, err := s.commitDiagnosticRepair(t.Context(), rec.SitesAfter[0], before, "rollback-test"); err != nil {
		t.Fatal(err)
	}
	current, err := s.Sites.Get(before.ID)
	if err != nil || !current.UpstreamInsecure {
		t.Fatal("rollback failed")
	}
}

func TestDiagnosticRepairAllowlist(t *testing.T) {
	st := sites.Site{Enabled: true, TLS: sites.TLSAuto, Cloudflare: &sites.CloudflareDNS{Proxied: true}, UpstreamTLS: true, UpstreamInsecure: true}
	if diagnosticPatch(st, "upstreamTLS", true) != "" || diagnosticPatch(st, "missingDNS", false) != "" {
		t.Fatal("unapproved downgrade or missing credentials")
	}
	if diagnosticPatch(st, "unverified", true) == "" || diagnosticPatch(st, "missingDNS", true) == "" {
		t.Fatal("repair missing")
	}
	st.Cloudflare.Proxied = false
	if diagnosticPatch(st, "missingDNS", true) != "" {
		t.Fatal("DNS-only site changed")
	}
}

func TestDiagnosticClassification(t *testing.T) {
	for _, tc := range []struct {
		status int
		tls    bool
		want   string
	}{
		{200, false, ""}, {302, false, ""}, {401, false, ""}, {403, false, "denied"}, {502, true, "upstreamTLS"}, {502, false, "upstream"}, {525, false, "handshake"}, {526, false, "certificate"},
	} {
		if got := diagnosticCode(probe.Answer{Code: tc.status}, nil, sites.Site{UpstreamTLS: tc.tls}); got != tc.want {
			t.Errorf("%+v => %q", tc, got)
		}
	}
	if diagnosticCode(probe.Answer{Code: 200, CertErr: errors.New("untrusted")}, nil, sites.Site{}) != "certificate" {
		t.Fatal("untrusted TLS accepted")
	}
}

func TestDiagnosticPrivacyAndScope(t *testing.T) {
	now := time.Now()
	a := diagnosticIssue{Site: "private", Host: "secret.example", Code: "upstreamTLS", Status: 502}
	b := diagnosticIssue{Site: "other", Host: "other.example", Code: "secret"}
	first := mergeDiagnostics(nil, []diagnosticIssue{a, b, a}, "", now)
	second := mergeDiagnostics(first, []diagnosticIssue{a}, a.Site, now.Add(time.Hour))
	if len(second) != 2 || second[1].Count != 2 || second[1].First != now {
		t.Fatalf("bad history: %+v", second)
	}
	if got := diagnosticPayload(second); got != "{\"upstreamTLS\":1}" {
		t.Fatalf("unexpected payload %s", got)
	}
	if len(mergeDiagnostics(second, nil, a.Site, now)) != 1 {
		t.Fatal("scope lost")
	}
}

func TestDiagnosticStorage(t *testing.T) {
	s, _ := presetServer(t)
	if err := os.MkdirAll(s.Paths.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	d := diagnosticReport{Options: diagnosticOptions{Hours: 6, Changes: true}}
	if err := s.saveDiagnostics(d); err != nil {
		t.Fatal(err)
	}
	got, err := s.readDiagnostics()
	if err != nil || !sameJSONValue(got.Options, d.Options) {
		t.Fatalf("read: %+v %v", got, err)
	}
	info, err := os.Stat(s.diagnosticFile())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("expected private state")
	}
}
func TestDiagnosticRejectRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.Host != "example.test" {
			t.Error("wrong route")
		}
		w.Header().Set("Location", "https://example.invalid/")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	env := probe.Env{HTTPPort: srv.Listener.Addr().(*net.TCPAddr).Port}
	a, e := probe.LocalPath(t.Context(), sites.Site{TLS: sites.TLSOff}, "example.test", env, "/health")
	if e != nil || a.Code != 302 {
		t.Fatalf("%v %v", a, e)
	}
}
