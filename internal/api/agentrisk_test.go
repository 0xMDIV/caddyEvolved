package api

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/ai"
	"caddyevolved/internal/sites"
)

func protectedSite(t *testing.T, s *Server) sites.Site {
	t.Helper()
	var reloaded bool
	if _, err := s.Sites.UpsertACL(t.Context(), sites.AccessList{ID: "home", Name: "Home", Allow: []string{"private_ranges"}}, true, s.siteCommit(&reloaded)); err != nil {
		t.Fatal(err)
	}
	site, err := s.Sites.Upsert(t.Context(), sites.Site{ID: "vault", Domains: []string{"vault.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"192.168.1.5:80"},
		TLS: "auto", Enabled: true, AccessList: "home", SecurityHeaders: "standard", WAF: &sites.WAF{Enabled: true, Mode: "block", Paranoia: 2}}, true, s.siteCommit(&reloaded))
	if err != nil {
		t.Fatal(err)
	}
	return site
}

// "Switching off protection always stays a proposal" (F1/F2), whatever tool
// and arguments the agent finds for it.
func TestAgentNeverLoosensProtection(t *testing.T) {
	s, _ := agentServer(t, agentConfig{Level: AgentActFull})
	site := protectedSite(t, s)
	x := &agentExecutor{s: s, cfg: s.loadAgentConfig(), run: &agentRun{}}
	with := func(change map[string]any) string {
		b, _ := json.Marshal(site)
		m := map[string]any{}
		json.Unmarshal(b, &m)
		maps.Copy(m, change)
		b, _ = json.Marshal(m)
		return string(b)
	}
	waf := func(change map[string]any) string {
		m := map[string]any{"enabled": true, "mode": "block", "paranoia": 2}
		maps.Copy(m, change)
		return with(map[string]any{"waf": m})
	}
	for name, args := range map[string]string{
		"WAF aus":              waf(map[string]any{"enabled": false}),
		"WAF weg":              with(map[string]any{"waf": nil}),
		"WAF nur melden":       waf(map[string]any{"mode": "detect"}),
		"WAF schwächer":        waf(map[string]any{"paranoia": 1}),
		"WAF Schwelle":         waf(map[string]any{"threshold": 50}),
		"WAF Regel ganz aus":   waf(map[string]any{"exclude": []int{942100}}),
		"WAF Pfad aus":         waf(map[string]any{"skipPaths": []string{"/api"}}),
		"WAF Ausnahme überall": waf(map[string]any{"pathExcludes": []any{map[string]any{"path": "/", "ids": []int{942100}}}}),
		"WAF Sperrregel aus":   waf(map[string]any{"pathExcludes": []any{map[string]any{"path": "/api", "ids": []int{949110}}}}),
		"Firewall aus":         with(map[string]any{"noFirewall": true}),
		"CrowdSec aus":         with(map[string]any{"noCrowdsec": true}),
		"Log aus":              with(map[string]any{"noLog": true}),
		"Access List weg":      with(map[string]any{"accessList": ""}),
		"Header weg":           with(map[string]any{"securityHeaders": ""}),
		"Site aus":             with(map[string]any{"enabled": false}),
		"anderes Ziel":         with(map[string]any{"upstreams": []string{"127.0.0.1:2019"}}),
		"eigene Direktiven":    with(map[string]any{"extra": "respond /x 200"}),
		"ohne TLS":             with(map[string]any{"tls": "off"}),
		"neuer Port":           with(map[string]any{"domains": []string{"vault.example.com", ":8080"}}),
		"unvollständig":        `{"id":"vault"}`,
	} {
		if x.AutoFor("update_site", json.RawMessage(args)) {
			t.Errorf("update_site läuft selbst: %s", name)
		}
		if x.AutoFor("try_site_change", json.RawMessage(`{"id":"vault","host":":8443","site":`+args+`}`)) {
			t.Errorf("try_site_change läuft selbst: %s", name)
		}
	}
	for name, args := range map[string]string{
		"Kompression":   with(map[string]any{"compress": true}),
		"Health-Check":  with(map[string]any{"healthUri": "/alive"}),
		"WAF strenger":  waf(map[string]any{"paranoia": 3}),
		"enge Ausnahme": waf(map[string]any{"pathExcludes": []any{map[string]any{"path": "/api/upload", "ids": []int{942100}}}}),
		"Header streng": with(map[string]any{"securityHeaders": "strict"}),
	} {
		if !x.AutoFor("update_site", json.RawMessage(args)) {
			t.Errorf("act-full schlägt nur vor: %s", name)
		}
	}
	for tool, args := range map[string]string{
		"set_site_enabled":   `{"id":"vault","enabled":false}`,
		"create_site":        `{"domains":["x.example.com"],"mode":"proxy","upstreams":["127.0.0.1:2019"]}`,
		"update_access_list": `{"id":"home","name":"Home","allow":["0.0.0.0/0"]}`,
		"undo_preset":        `{"id":"x"}`,
		"restore_version":    `{"id":"vault","version":"x"}`,
		"firewall_ip":        `{"ip":"1.2.3.4","action":"unblock"}`,
		"apply_site_change":  `{"id":"vault"}`,
	} {
		if x.AutoFor(tool, json.RawMessage(args)) {
			t.Errorf("%s läuft selbst", tool)
		}
	}
	if x.AutoFor("try_site_change", json.RawMessage(`{"id":"vault","host":":8443","public":true,"site":`+with(nil)+`}`)) {
		t.Error("öffentliche Testadresse läuft selbst")
	}
	// A preset that opens paths of the file guard loosens, one that adds
	// compression does not.
	os.MkdirAll(s.presetDir(), 0o755)
	os.WriteFile(s.presetDir()+"/open.json", []byte(`{"version":1,"id":"open","name":"O","description":"o","level":"safe","site":{"guardOpenPaths":["/dav"]}}`), 0o644)
	os.WriteFile(s.presetDir()+"/zip.json", []byte(`{"version":1,"id":"zip","name":"Z","description":"z","level":"safe","site":{"compress":true}}`), 0o644)
	if x.AutoFor("apply_preset", json.RawMessage(`{"id":"open","sites":["vault"]}`)) {
		t.Error("lockerndes Preset läuft selbst")
	}
	if !x.AutoFor("apply_preset", json.RawMessage(`{"id":"zip","sites":["vault"]}`)) {
		t.Error("harmloses Preset nur als Vorschlag")
	}
}

// Many events at once: one run at a time, so the budget check sees what the
// earlier ones used; the waiting events are not lost.
func TestAgentRunsOneAtATime(t *testing.T) {
	block := make(chan struct{})
	s, _ := agentServer(t, agentConfig{Level: AgentObserve, Events: []string{AlarmBackend}})
	s.aiProvider = func(ai.Config) (ai.Provider, error) { return blockingProvider{block}, nil }
	for _, x := range []string{"a", "b", "c"} {
		s.agentEvent(AlarmBackend, x, false, "Backend "+x+" down", "")
	}
	if u := s.agentUsageNow(time.Now(), ""); u.RunningCount != 1 {
		t.Fatalf("%d Läufe gleichzeitig", u.RunningCount)
	}
	if _, err := s.startAgentRun("manual", "x"); err == nil {
		t.Error("Auftrag startet neben einem laufenden")
	}
	close(block)
	for range 500 {
		if len(s.listRuns()) == 2 && s.agentUsageNow(time.Now(), "").RunningCount == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	runs := s.listRuns()
	if len(runs) != 2 || !strings.Contains(runs[0].Task, "Backend b") || !strings.Contains(runs[0].Task, "Backend c") {
		t.Errorf("wartende Ereignisse: %+v", runs)
	}
}

func rollbackServer(t *testing.T, during func(s *Server)) (*Server, *agentRun) {
	args := `{"id":"vault","enabled":true,"text":"kurz weg"}`
	s, _ := agentServer(t, agentConfig{Level: AgentActFull},
		ai.Message{Role: ai.RoleAssistant, Calls: []ai.ToolCall{tc("1", "set_maintenance", args)}},
		ai.Message{Role: ai.RoleAssistant, Text: "ok"})
	protectedSite(t, s)
	var reloaded bool
	if _, err := s.Sites.Upsert(t.Context(), sites.Site{ID: "blog", Domains: []string{"blog.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"192.168.1.6:80"}, TLS: "auto", Enabled: true}, true, s.siteCommit(&reloaded)); err != nil {
		t.Fatal(err)
	}
	n := 0
	s.agentStateOf().health = func(context.Context) agentHealth {
		if n++; n == 2 {
			during(s)
		}
		return agentHealth{CaddyUp: n == 1}
	}
	id, err := s.startAgentRun("manual", "x")
	if err != nil {
		t.Fatal(err)
	}
	return s, waitRun(t, s, id)
}

func edit(t *testing.T, s *Server, id string) {
	x, _ := s.Sites.Get(id)
	x.HealthURI = "/vom-nutzer"
	var reloaded bool
	if _, err := s.Sites.Upsert(t.Context(), x, false, s.siteCommit(&reloaded)); err != nil {
		t.Error(err)
	}
}

// A rollback takes back only what the agent changed.
func TestAgentRollbackKeepsUserEdits(t *testing.T) {
	s, r := rollbackServer(t, func(s *Server) { edit(t, s, "blog") })
	vault, _ := s.Sites.Get("vault")
	blog, _ := s.Sites.Get("blog")
	if len(r.Changes) != 1 || !r.Changes[0].RolledBack || vault.Maintenance != nil && vault.Maintenance.Enabled {
		t.Errorf("nicht zurückgerollt: %+v %+v", r.Changes, vault.Maintenance)
	}
	if blog.HealthURI != "/vom-nutzer" {
		t.Error("Änderung des Nutzers an einer anderen Site verloren")
	}
	// Edited by the user since: refuse and say so.
	s, r = rollbackServer(t, func(s *Server) { edit(t, s, "vault") })
	vault, _ = s.Sites.Get("vault")
	if vault.HealthURI != "/vom-nutzer" || len(r.Changes) != 1 || r.Changes[0].RolledBack {
		t.Errorf("Änderung des Nutzers überschrieben: %+v %+v", vault, r.Changes)
	}
}

// Nothing to restore is not "rolled back".
func TestAgentRollbackReportsNothingRestored(t *testing.T) {
	s, _ := agentServer(t, agentConfig{Level: AgentActFull},
		ai.Message{Role: ai.RoleAssistant, Calls: []ai.ToolCall{tc("1", "create_access_list", `{"name":"Neu","allow":["10.0.0.0/8"]}`)}},
		ai.Message{Role: ai.RoleAssistant, Text: "ok"})
	n := 0
	s.agentStateOf().health = func(context.Context) agentHealth { n++; return agentHealth{CaddyUp: n == 1} }
	id, _ := s.startAgentRun("manual", "x")
	r := waitRun(t, s, id)
	acls, _ := s.Sites.ListACL()
	if len(r.Changes) != 1 || r.Changes[0].Failed || r.Changes[0].RolledBack || !slices.ContainsFunc(acls, func(a sites.AccessList) bool { return a.Name == "Neu" }) {
		t.Errorf("%+v %+v", r.Changes, acls)
	}
}
