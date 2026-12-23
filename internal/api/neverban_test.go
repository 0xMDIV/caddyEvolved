package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"caddyevolved/internal/neverban"
)

type testDetector struct{}

func (testDetector) Local() (s, l, g []netip.Prefix) {
	return []netip.Prefix{netip.MustParsePrefix("192.168.10.28/32")}, []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, nil
}
func (testDetector) Home(context.Context) []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
}
func (testDetector) SSH() []netip.Prefix { return nil }

func TestNeverBanAPI(t *testing.T) {
	s, read, write := testServer(t)
	s.NeverBan = neverban.New(testDetector{})
	s.NeverBan.Refresh(context.Background(), true)
	call := func(method, path, body, token string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Blocking the own public address is refused and recorded.
	code, out := call(http.MethodPost, "/api/firewall/quick", `{"ip":"203.0.113.7","action":"block"}`, write)
	if code != http.StatusConflict || out["code"] != "neverBan" || !strings.Contains(out["message"].(string), "home") {
		t.Fatalf("Sperre der eigenen IP: %d %v", code, out)
	}
	code, out = call(http.MethodGet, "/api/firewall/neverban", "", read)
	prev, _ := out["prevented"].([]any)
	if code != 200 || len(prev) != 1 || prev[0].(map[string]any)["why"] != "home" {
		t.Fatalf("Protokoll: %d %v", code, out)
	}
	ents, _ := out["entries"].([]any)
	if len(ents) != 3 {
		t.Errorf("Einträge: %v", ents)
	}

	code, out = call(http.MethodGet, "/api/ipspec/resolve?entry=192.168.10.*&entry=lan&entry=any&entry=10.*.5.*", "", read)
	list, _ := out["entries"].([]any)
	if code != 200 || len(list) != 4 {
		t.Fatalf("resolve: %d %v", code, out)
	}
	first := list[0].(map[string]any)
	if first["normalized"] != "192.168.10.0/24" || first["protected"] != "lan" {
		t.Errorf("Wildcard: %v", first)
	}
	if nets := list[1].(map[string]any)["nets"].([]any); len(nets) != 1 || nets[0] != "192.168.10.0/24" {
		t.Errorf("lan: %v", nets)
	}
	if list[2].(map[string]any)["warning"] == nil || list[3].(map[string]any)["error"] == nil {
		t.Errorf("any/ungültig: %v %v", list[2], list[3])
	}
}
