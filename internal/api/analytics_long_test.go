package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"caddyevolved/internal/analytics"
	"caddyevolved/internal/daystats"
)

func TestAnalyticsLongRangesFromDayStats(t *testing.T) {
	s, read, _ := testServer(t)
	s.Analytics = analytics.New(filepath.Join(t.TempDir(), "a.json"))
	st, err := daystats.Open(daystats.Config{Dir: t.TempDir(), Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	s.Stats = st
	now := time.Now().UTC()
	for _, ago := range []int{100, 10, 1, 0} { // chronological, like the log
		ts := now.AddDate(0, 0, -ago).Add(-time.Minute)
		st.AddLine([]byte(fmt.Sprintf(`{"ts":%f,"msg":"handled request","request":{"client_ip":"203.0.113.7","method":"GET","host":"a.example.com","uri":"/"},"duration":0.01,"size":10,"status":200}`, float64(ts.UnixNano())/1e9)))
	}
	for rng, days := range map[string]int{"90d": 90, "180d": 180, "360d": 360} {
		req := httptest.NewRequest(http.MethodGet, "/api/analytics?range="+rng, nil)
		req.Header.Set("Authorization", "Bearer "+read)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", rng, rec.Code, rec.Body)
		}
		var out struct {
			Report struct {
				Step   string `json:"step"`
				Series []struct {
					Requests int64 `json:"requests"`
					NoData   bool  `json:"noData"`
				} `json:"series"`
				Totals struct {
					Requests int64 `json:"requests"`
				} `json:"totals"`
			} `json:"report"`
		}
		json.Unmarshal(rec.Body.Bytes(), &out)
		if out.Report.Step != "24h" || len(out.Report.Series) != days {
			t.Errorf("%s: step %q, %d Punkte", rng, out.Report.Step, len(out.Report.Series))
		}
		var sum int64
		for _, p := range out.Report.Series {
			sum += p.Requests
		}
		if sum != out.Report.Totals.Requests {
			t.Errorf("%s: Summe %d != totals %d", rng, sum, out.Report.Totals.Requests)
		}
		want := int64(3)
		if days > 100 {
			want = 4
		}
		if sum != want {
			t.Errorf("%s: %d Requests, wollen %d", rng, sum, want)
		}
		if days > 100 && !out.Report.Series[0].NoData {
			t.Errorf("%s: erster Tag vor Beginn der Ablage sollte noData sein", rng)
		}
	}
}
