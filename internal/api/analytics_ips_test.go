package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"caddyevolved/internal/analytics"
	"caddyevolved/internal/daystats"
)

func TestAnalyticsServerIPs(t *testing.T) {
	s, read, _ := testServer(t)
	s.Analytics = analytics.New(filepath.Join(t.TempDir(), "a.json"))
	store, err := daystats.Open(daystats.Config{Dir: t.TempDir(), Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	s.Stats = store
	var calls atomic.Int32
	s.analyticsIPs.lookup = func(_ context.Context, family string) netip.Addr {
		calls.Add(1)
		if family == "tcp6" {
			return netip.MustParseAddr("2606:4700:4700::1111")
		}
		return netip.MustParseAddr("8.8.8.8")
	}
	for _, ip := range []string{"10.0.0.7", "2606:4700:4700::1112", "8.8.8.8", "2606:4700:4700:0:0:0:0:1111"} {
		line := []byte(fmt.Sprintf(`{"ts":%f,"msg":"handled request","request":{"client_ip":%q,"method":"GET","host":"a.example.com","uri":"/"},"duration":0.01,"size":10,"status":200}`, float64(time.Now().UnixNano())/1e9, ip))
		s.Analytics.Ingest(line)
		store.AddLine(line)
	}
	handler := s.Handler()
	get := func(url string) analytics.Report {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/analytics"+url, nil)
		req.Header.Set("Authorization", "Bearer "+read)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var data struct {
			Report   analytics.Report
			Requests []analytics.Request
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &data) != nil {
			t.Fatalf("%s: %d %s", url, rec.Code, rec.Body.String())
		}
		if url[0] == '/' && (len(data.Requests) != 1 || data.Requests[0].IP != "2606:4700:4700::1112") {
			t.Fatalf("recent limit must apply after filtering: %+v", data.Requests)
		}
		return data.Report
	}
	if len(get("?range=24h").Top["ips"]) != 4 || calls.Load() != 0 {
		t.Fatal("default must not filter or look up addresses")
	}
	for _, rng := range []string{"24h", "90d"} {
		rep := get("?range=" + rng + "&hideServer=1")
		if rep.Totals.Requests != 4 || len(rep.Top["ips"]) != 2 {
			t.Fatalf("%s: %d requests, ranking %+v", rng, rep.Totals.Requests, rep.Top["ips"])
		}
		for _, ip := range rep.Top["ips"] {
			if ip.Key != "10.0.0.7" && ip.Key != "2606:4700:4700::1112" {
				t.Fatalf("unexpected IP: %s", ip.Key)
			}
		}
	}
	get("/recent?limit=1&hideServer=1")
	if len(get("?range=24h").Top["ips"]) != 4 || calls.Load() != 2 {
		t.Fatal("expected reversible filtering and one lookup per address family")
	}
}

func TestAnalyticsIgnorePrivateEgress(t *testing.T) {
	s := new(Server)
	s.analyticsIPs.lookup = func(context.Context, string) netip.Addr {
		return netip.MustParseAddr("192.168.10.1")
	}
	if len(s.hiddenIPs(httptest.NewRequest("GET", "/?hideServer=1", nil))) != 0 {
		t.Fatal("private IP should stay visible")
	}
}
