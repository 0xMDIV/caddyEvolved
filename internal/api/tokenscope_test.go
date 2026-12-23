package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/ipspec"
)

func tokenCall(s *Server, token, method, path, remote, xff, body string) (int, string) {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+token)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestTokenAreas(t *testing.T) {
	s, _, _ := aiServer(t)
	plain, _, err := s.Auth.CreateToken(auth.TokenSpec{Name: "fw", Scope: auth.ScopeWrite, Areas: []string{"firewall"}})
	if err != nil {
		t.Fatal(err)
	}
	const lan = "192.168.10.5:1234"
	if c, b := tokenCall(s, plain, "GET", "/api/firewall", lan, "", ""); c != 200 {
		t.Errorf("Firewall lesen: %d %s", c, b)
	}
	for _, p := range []string{"/api/sites", "/api/global", "/api/caddyfile", "/api/backups", "/api/audit", "/metrics"} {
		if c, _ := tokenCall(s, plain, "GET", p, lan, "", ""); c == 200 {
			t.Errorf("%s trotz Bereich firewall erlaubt", p)
		}
	}
	if areaAllowed([]string{"firewall"}, areaOf("/api/unbekannt")) {
		t.Error("unbekannter Pfad offen")
	}
	// MCP lists only the tools of the area, and calls outside are refused.
	_, b := tokenCall(s, plain, "POST", "/mcp", lan, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var out struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	json.Unmarshal([]byte(b), &out)
	names := map[string]bool{}
	for _, x := range out.Result.Tools {
		names[x.Name] = true
	}
	if !names["get_firewall"] || names["list_sites"] || names["service_action"] {
		t.Errorf("Werkzeuge: %v", names)
	}
	_, b = tokenCall(s, plain, "POST", "/mcp", lan, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sites"}}`)
	if !bytes.Contains([]byte(b), []byte("token_area")) {
		t.Errorf("list_sites nicht verweigert: %s", b)
	}
	if _, _, err := s.Auth.CreateToken(auth.TokenSpec{Name: "x", Scope: "read", Areas: []string{"quatsch"}}); err == nil {
		t.Error("unbekannter Bereich angenommen")
	}
}

// Every tool and every authenticated route group belongs to an area, or a
// limited token could never use it (or a new one would be forgotten).
func TestEveryToolHasArea(t *testing.T) {
	for _, tool := range mcpTools {
		if toolArea(tool) == "" {
			t.Errorf("%s: kein Bereich", tool.Name)
		}
	}
}

func TestTokenIPAllowed(t *testing.T) {
	env := ipspec.Env{LAN: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}
	for _, c := range []struct {
		list []string
		hops []string
		want bool
	}{
		{nil, []string{"203.0.113.7"}, true},
		{[]string{"lan"}, []string{"192.168.10.9"}, true},
		{[]string{"lan"}, []string{"203.0.113.7"}, false},
		{[]string{"lan"}, []string{"127.0.0.1"}, true},
		{[]string{"203.0.113.7"}, []string{"127.0.0.1"}, false},
		{[]string{"192.168.10.0/24"}, []string{"192.168.10.9"}, true},
		// A visitor prepending a LAN address to X-Forwarded-For stays out.
		{[]string{"lan"}, []string{"192.168.10.9", "203.0.113.7"}, false},
		{[]string{"lan"}, []string{"unsinn"}, false},
		{[]string{"lan"}, nil, false},
	} {
		if got := tokenIPAllowed(c.list, c.hops, env); got != c.want {
			t.Errorf("%v %v: %v", c.list, c.hops, got)
		}
	}
}

func TestTokenIPLimit(t *testing.T) {
	s, _, _ := aiServer(t)
	plain, _, err := s.Auth.CreateToken(auth.TokenSpec{Name: "lan", Scope: auth.ScopeRead, IPs: []string{"192.168.10.*"}})
	if err != nil {
		t.Fatal(err)
	}
	if l := s.Auth.ListTokens(); l[0].IPs[0] != "192.168.10.0/24" {
		t.Errorf("nicht normalisiert: %v", l[0].IPs)
	}
	if c, _ := tokenCall(s, plain, "GET", "/api/sites", "192.168.10.7:1", "", ""); c != 200 {
		t.Errorf("aus dem LAN: %d", c)
	}
	if c, _ := tokenCall(s, plain, "GET", "/api/sites", "203.0.113.7:1", "", ""); c != 401 {
		t.Errorf("von außen: %d", c)
	}
	if c, _ := tokenCall(s, plain, "GET", "/api/sites", "127.0.0.1:1", "192.168.10.7, 203.0.113.7", ""); c != 401 {
		t.Errorf("gefälschtes X-Forwarded-For: %d", c)
	}
	// MCP through caddy: the in-process call keeps the visitor's address.
	_, b := tokenCall(s, plain, "POST", "/mcp", "127.0.0.1:1", "192.168.10.7", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sites"}}`)
	if bytes.Contains([]byte(b), []byte(`"isError":true`)) || !bytes.Contains([]byte(b), []byte(`"isError":false`)) {
		t.Errorf("MCP über caddy: %s", b)
	}
	if l := s.Auth.ListTokens(); l[0].LastIP != "192.168.10.7" {
		t.Errorf("zuletzt benutzt von: %q", l[0].LastIP)
	}
}

func TestAgentRequiresBrowser(t *testing.T) {
	s, _, _ := aiServer(t)
	token, _, err := s.Auth.CreateToken(auth.TokenSpec{Name: "system", Scope: auth.ScopeWrite})
	if err != nil {
		t.Fatal(err)
	}
	for path, method := range map[string]string{"/api/agent": "PUT", "/api/agent/stop": "POST", "/api/agent/run": "POST"} {
		if code, _ := tokenCall(s, token, method, path, "127.0.0.1:1234", "", "{}"); code != 403 {
			t.Errorf("%s: %d", path, code)
		}
	}
}
