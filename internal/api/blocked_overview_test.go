package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"caddyevolved/internal/autoban"
	"caddyevolved/internal/daystats"
)

func TestBlockedOverview(t *testing.T) {
	s, read, _ := testServer(t)
	st, _ := daystats.Open(daystats.Config{Dir: t.TempDir(), Location: time.UTC})
	s.Stats = st
	s.Bans = autoban.Open(filepath.Join(t.TempDir(), "ab.json"))
	now := time.Now().UTC()
	for i, c := range []struct {
		ago   int
		ip    string
		block string
	}{{3, "198.51.100.7", "firewall-ip"}, {1, "198.51.100.8", "protected-path"}, {1, "198.51.100.9", "protected-path"}, {0, "2001:db8:1:2::5", "trap"}} {
		ts := now.AddDate(0, 0, -c.ago).Add(time.Duration(i) * time.Second)
		st.AddLine([]byte(fmt.Sprintf(`{"ts":%f,"msg":"handled request","request":{"client_ip":%q,"method":"GET","host":"a.example.com","uri":"/"},"duration":0.01,"size":1,"status":404,"cev_block":%q}`, float64(ts.UnixNano())/1e9, c.ip, c.block)))
	}
	req := httptest.NewRequest(http.MethodGet, "/api/firewall/overview?range=30d", nil)
	req.Header.Set("Authorization", "Bearer "+read)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var out struct {
		Days []struct {
			Date   string           `json:"date"`
			Blocks map[string]int64 `json:"blocks"`
		} `json:"days"`
		Reasons []struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		} `json:"reasons"`
		Nets []struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		} `json:"nets"`
		Bans []any `json:"bans"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Days) != 30 {
		t.Fatalf("Tage %d", len(out.Days))
	}
	if out.Days[28].Blocks["protected-path"] != 2 || out.Days[26].Blocks["firewall-ip"] != 1 {
		t.Errorf("Tage: %+v", out.Days[26:])
	}
	if len(out.Nets) == 0 || out.Nets[0].Key != "198.51.100.0/24" || out.Nets[0].Count != 3 {
		t.Errorf("Netze: %+v", out.Nets)
	}
	if out.Reasons[0].Key != "protected-path" || out.Reasons[0].Count != 2 {
		t.Errorf("Gründe: %+v", out.Reasons)
	}
	if out.Bans == nil {
		t.Error("bans fehlt")
	}
}
