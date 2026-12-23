package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHistoryAPI(t *testing.T) {
	s, tok := presetServer(t)
	call := func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	site := func(up string) string {
		return `{"domains":["a.example.com"],"mode":"proxy","upstreams":["` + up + `"],"tls":"auto","enabled":true}`
	}
	const id = "a-example-com"
	if c, o := call("POST", "/api/sites", site("127.0.0.1:1")); c != 201 {
		t.Fatalf("%d %v", c, o)
	}
	call("PUT", "/api/sites/"+id, site("127.0.0.1:2"))
	call("PUT", "/api/sites/"+id, site("127.0.0.1:2")) // unchanged: no version
	_, out := call("GET", "/api/sites/"+id+"/history", "")
	vs, _ := out["versions"].([]any)
	if len(vs) != 2 {
		t.Fatalf("Versionen: %v", out)
	}
	newest, first := vs[0].(map[string]any), vs[1].(map[string]any)
	if newest["actor"] != "token schreiber" || newest["current"] != true || first["action"] != "created" {
		t.Errorf("%v / %v", newest, first)
	}
	_, out = call("GET", "/api/sites/"+id+"/history/"+newest["id"].(string), "")
	b, _ := json.Marshal(out["changes"])
	if !strings.Contains(string(b), "+") || !strings.Contains(string(b), "127.0.0.1:2") || !strings.Contains(string(b), id+".caddy") {
		t.Errorf("Diff: %s", b)
	}
	if c, o := call("POST", "/api/sites/"+id+"/history/"+first["id"].(string)+"/restore", ""); c != 200 {
		t.Fatalf("%d %v", c, o)
	}
	got, _ := s.Sites.Get(id)
	if got.Upstreams[0] != "127.0.0.1:1" {
		t.Errorf("nicht zurückgesetzt: %v", got.Upstreams)
	}

	// A deleted site can be brought back.
	call("DELETE", "/api/sites/"+id, "")
	_, out = call("GET", "/api/history/deleted", "")
	del, _ := out["sites"].([]any)
	if len(del) != 1 {
		t.Fatalf("%v", out)
	}
	if c, o := call("POST", "/api/sites/"+id+"/history/"+del[0].(map[string]any)["version"].(string)+"/restore", ""); c != 200 {
		t.Fatalf("%d %v", c, o)
	}
	if _, err := s.Sites.Get(id); err != nil {
		t.Error(err)
	}
	if c, _ := call("GET", "/api/sites/"+id+"/history/gibtsnicht", ""); c != 404 {
		t.Errorf("unbekannte Version: %d", c)
	}

	// Global options.
	call("PUT", "/api/global", `{"hardening":{"enabled":true,"strictSniHost":true}}`)
	call("PUT", "/api/global", `{}`)
	_, out = call("GET", "/api/global/history", "")
	if vs, _ = out["versions"].([]any); len(vs) != 3 {
		t.Fatalf("global: %v", out)
	}
}
