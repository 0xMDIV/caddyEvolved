package api

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/sites"
)

func TestMCPDiagnosticViews(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	st, err := s.Sites.Upsert(t.Context(), sites.Site{
		Enabled: true, Domains: []string{"test.example.org"}, Mode: "proxy", TLS: "auto",
		Upstreams: []string{"127.0.0.1:8080"}, UpstreamTLS: true, UpstreamInsecure: true,
	}, true, s.siteCommit(&reloaded))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.Paths.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	d := diagnosticReport{Advice: "private-advice", Scope: st.ID, Issues: []diagnosticIssue{
		{Site: st.ID, Host: "test.example.org", Code: "unverified"},
		{Site: "other", Host: "other.example.org", Code: "denied"},
	}}
	for i := 1; i <= 55; i++ {
		d.Checked = i
		d.Last = time.Unix(int64(i), 0).UTC()
		d.recordRun(d.Issues[:1])
	}
	if len(d.History) != 50 || d.History[0].Checked != 55 || d.History[49].Checked != 6 {
		t.Fatal("invalid retention or order")
	}
	if err := s.saveDiagnostics(d); err != nil {
		t.Fatal(err)
	}
	call := func(name string, areas []string, want string, denied bool) {
		t.Helper()
		token, _, err := s.Auth.CreateToken(auth.TokenSpec{Name: fmt.Sprint(name, len(areas)), Scope: auth.ScopeRead, Areas: areas})
		if err != nil {
			t.Fatal(err)
		}
		args := "{}"
		if name == "get_diagnostics" {
			args = fmt.Sprintf(`{"site":%q}`, st.ID)
		} else if name == "preview_diagnostic_repair" {
			args = fmt.Sprintf(`{"site":%q,"code":"unverified"}`, st.ID)
		}
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
		_, out := rpc(t, s, token, body, nil)
		res, _ := out["result"].(map[string]any)
		text := firstText(res)
		if (res["isError"] == true) != denied || !strings.Contains(text, want) {
			t.Fatalf("%s: %.240s", name, text)
		}
		for _, secret := range []string{"private-advice", "other.example.org", "127.0.0.1", "confirm"} {
			if strings.Contains(text, secret) {
				t.Fatalf("%s leaked %s", name, secret)
			}
		}
	}
	call("get_diagnostics", []string{auth.AreaStatus}, "test.example.org", false)
	call("get_diagnostic_history", []string{auth.AreaStatus}, `"unverified":1`, false)
	call("preview_diagnostic_repair", []string{auth.AreaSites}, "403", true)
	call("preview_diagnostic_repair", []string{auth.AreaSites, auth.AreaStatus}, `"upstreamInsecure":false`, false)
	current, err := s.Sites.Get(st.ID)
	if err != nil || !sameJSONValue(current, st) || len(s.loadApplied()) != 0 {
		t.Fatal("preview modified site or repair history")
	}
}
