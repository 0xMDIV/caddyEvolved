package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSiteScoreAPI(t *testing.T) {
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
	call("POST", "/api/sites", `{"domains":["a.example.com"],"mode":"proxy","upstreams":["127.0.0.1:1"],"tls":"auto","enabled":true}`)
	const base = "/api/sites/a-example-com/score"
	c, before := call("GET", base, "")
	if c != 200 || before["grade"] == "" {
		t.Fatalf("%d %v", c, before)
	}
	if c, out := call("POST", base+"/headers/preview", ""); c != 200 || !strings.Contains(out["changes"].([]any)[0].(map[string]any)["diff"].(string), "nosniff") {
		t.Fatalf("Vorschau: %d %v", c, out)
	}
	if c, out := call("POST", base+"/headers/apply", ""); c != 200 || out["changed"] != true {
		t.Fatalf("beheben: %d %v", c, out)
	}
	_, after := call("GET", base, "")
	if after["points"].(float64) <= before["points"].(float64) {
		t.Errorf("Score nicht höher: %v → %v", before["points"], after["points"])
	}
	for _, x := range after["checks"].([]any) {
		if x := x.(map[string]any); strings.HasPrefix(x["title"].(string), "score.") || strings.HasPrefix(x["detail"].(string), "score.") {
			t.Errorf("Text fehlt: %v", x)
		}
	}
	if c, _ := call("POST", base+"/login/apply", ""); c != 404 {
		t.Errorf("Prüfpunkt ohne Korrektur: %d", c)
	}
	if _, l := call("GET", "/api/sites", ""); l["scores"].(map[string]any)["a-example-com"] == nil {
		t.Error("Liste ohne Score")
	}
}
