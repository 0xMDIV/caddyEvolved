package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"caddyevolved/internal/analytics"
)

func TestFirewallLogRangeAndLimit(t *testing.T) {
	s, read, _ := testServer(t)
	s.Analytics = analytics.New(filepath.Join(t.TempDir(), "a.json"))
	os.MkdirAll(filepath.Dir(s.Paths.AccessLog), 0o755)
	f, _ := os.Create(s.Paths.AccessLog)
	now := time.Now()
	for i, c := range []struct {
		ago   time.Duration
		block string
		code  int
	}{
		{20 * 24 * time.Hour, "firewall-ip", 403},
		{2 * time.Hour, "protected-path", 404},
		{time.Hour, "", 403},
		{30 * time.Minute, "firewall-country", 403},
		{10 * time.Minute, "", 200},
	} {
		extra := ""
		if c.block != "" {
			extra = fmt.Sprintf(`,"cev_block":%q`, c.block)
		}
		line := fmt.Sprintf(`{"ts":%f,"msg":"handled request","request":{"client_ip":"203.0.113.%d","method":"GET","host":"a.example.com","uri":"/x"},"duration":0.01,"size":1,"status":%d%s}`+"\n",
			float64(now.Add(-c.ago).UnixNano())/1e9, i+1, c.code, extra)
		f.WriteString(line)
		s.Analytics.Ingest([]byte(line))
	}
	f.Close()
	get := func(q string) map[string]json.RawMessage {
		req := httptest.NewRequest(http.MethodGet, "/api/firewall/log?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+read)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", q, rec.Code, rec.Body)
		}
		var out map[string]json.RawMessage
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	count := func(raw json.RawMessage) int {
		var v []any
		json.Unmarshal(raw, &v)
		return len(v)
	}
	sum := func(raw json.RawMessage) map[string]int64 {
		var v []analytics.Entry
		json.Unmarshal(raw, &v)
		out := map[string]int64{}
		for _, e := range v {
			out[e.Key] = e.Count
		}
		return out
	}
	day := get("range=24h")
	if n := count(day["blocked"]); n != 3 {
		t.Errorf("24h: %d Einträge, wollen 3", n)
	}
	month := get("range=30d")
	if n := count(month["blocked"]); n != 4 {
		t.Errorf("30d: %d Einträge, wollen 4", n)
	}
	if r := sum(month["reasons"]); r["firewall-ip"] != 1 || r["waf"] != 1 || r["protected-path"] != 1 || r["firewall-country"] != 1 {
		t.Errorf("30d Gründe: %v", r)
	}
	// Same sums as analytics for the same range.
	rep := s.Analytics.Query(30*24*time.Hour, nil)
	for _, e := range rep.Top["blocks"] {
		if sum(month["reasons"])[e.Key] != e.Count {
			t.Errorf("%s: firewall-log %d, analytics %d", e.Key, sum(month["reasons"])[e.Key], e.Count)
		}
	}
	if n := count(get("range=30d&limit=2")["blocked"]); n != 2 {
		t.Errorf("limit=2: %d", n)
	}
	var rng string
	json.Unmarshal(month["range"], &rng)
	if rng != "30d" {
		t.Errorf("range = %q", rng)
	}
}

func TestWAFMatchedField(t *testing.T) {
	for data, want := range map[string][2]string{
		`Matched Data: s&sos found within ARGS:id: 1' OR '1'='1`:            {"ARGS:id", "1' OR '1'='1"},
		`Matched Data: ' found within REQUEST_BODY: {"name":"x'"}`:          {"REQUEST_BODY", `{"name":"x'"}`},
		`Matched Data: PUT found within REQUEST_METHOD: PUT`:                {"REQUEST_METHOD", "PUT"},
		`Matched Data: <script> found within REQUEST_HEADERS:Referer: <sc>`: {"REQUEST_HEADERS:Referer", "<sc>"},
		`Total Score: 5`: {"", ""},
	} {
		f, v := matchedField(data)
		if f != want[0] || v != want[1] {
			t.Errorf("%q: %q %q, wollen %v", data, f, v, want)
		}
	}
}
