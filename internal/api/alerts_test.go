package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"caddyevolved/internal/analytics"
)

func TestAlarmDebounce(t *testing.T) {
	var a alarmState
	now := time.Now()
	steps := []struct {
		ok   bool
		at   time.Duration
		want bool
	}{
		{true, 0, false},                // all fine, nothing to say
		{false, 0, true},                // problem appears
		{false, time.Minute, false},     // still there: quiet
		{false, 61 * time.Minute, true}, // after the cooldown: reminder
		{true, 62 * time.Minute, true},  // over
		{true, 63 * time.Minute, false},
	}
	for i, st := range steps {
		if got := a.due("backend|vw", st.ok, time.Hour, now.Add(st.at)); got != st.want {
			t.Errorf("Schritt %d: %v, erwartet %v", i, got, st.want)
		}
	}
}

// Acceptance D13: "Test senden" reaches ntfy; a stopped backend raises
// exactly one alarm, its recovery a second.
func TestAlarmNtfyAndBackend(t *testing.T) {
	s, _ := presetServer(t)
	var mu sync.Mutex
	var got []*http.Request
	var bodies []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, string(b))
		mu.Unlock()
	}))
	defer ntfy.Close()
	body := `{"targets":[{"id":"handy","kind":"ntfy","url":"` + ntfy.URL + `","topic":"cev-test","token":"tk_geheim"}],"occasions":{"backend":true},"cooldownMin":60}`
	req := httptest.NewRequest(http.MethodPut, "/api/alerts", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleAlarmsSave(rec, req)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "tk_geheim") {
		t.Fatalf("speichern: %d %s", rec.Code, rec.Body)
	}
	changed := strings.Replace(strings.Replace(body, ntfy.URL, "https://example.org", 1), `"token":"tk_geheim"`, `"tokenSet":true`, 1)
	rec = httptest.NewRecorder()
	s.handleAlarmsSave(rec, httptest.NewRequest(http.MethodPut, "/api/alerts", strings.NewReader(changed)))
	if rec.Code != 400 || s.loadAlarms().Targets[0].URL != ntfy.URL {
		t.Fatal("token moved to another target")
	}
	if fi, _ := os.Stat(s.alarmFile()); fi.Mode().Perm() != 0o600 {
		t.Errorf("Rechte %v", fi.Mode())
	}
	rec = httptest.NewRecorder()
	s.handleAlarmsTest(rec, httptest.NewRequest(http.MethodPost, "/api/alerts/test", strings.NewReader(`{}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"handy":"ok"`) {
		t.Fatalf("Test: %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	if len(got) != 1 || got[0].URL.Path != "/cev-test" || got[0].Header.Get("Authorization") != "Bearer tk_geheim" || !strings.Contains(bodies[0], "Testnachricht") {
		t.Fatalf("ntfy-Anfrage: %+v %q", got, bodies)
	}
	mu.Unlock()

	// Saving again without token keeps it.
	rec = httptest.NewRecorder()
	s.handleAlarmsSave(rec, httptest.NewRequest(http.MethodPut, "/api/alerts", strings.NewReader(strings.Replace(body, `"token":"tk_geheim"`, `"tokenSet":true`, 1))))
	if s.loadAlarms().Targets[0].Token != "tk_geheim" {
		t.Error("Token beim Speichern verloren")
	}

	sent := make(chan alarmMessage, 10)
	s.alarms.send = func(_ context.Context, _ AlarmTarget, m alarmMessage) error { sent <- m; return nil }
	b := newBackendWatch()
	b.onChange = func(site, from, to string, st BackendState) {
		s.alarm(AlarmBackend, site, to == "up", "Backend "+to, "")
	}
	b.apply("vw", []UpstreamState{{Address: "a:1", Up: true}})
	for range 4 {
		b.apply("vw", []UpstreamState{{Address: "a:1", Up: false, Error: "refused"}})
	}
	b.apply("vw", []UpstreamState{{Address: "a:1", Up: true}})
	var msgs []string
	timeout := time.After(2 * time.Second)
	for len(msgs) < 2 {
		select {
		case m := <-sent:
			msgs = append(msgs, m.Summary)
		case <-timeout:
			t.Fatalf("Meldungen: %v", msgs)
		}
	}
	select {
	case m := <-sent:
		t.Errorf("zusätzliche Meldung: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
	if strings.Join(msgs, ",") != "Backend down,Backend up" {
		t.Errorf("Meldungen: %v", msgs)
	}
}

func TestAlarmValidate(t *testing.T) {
	a := AlarmSettings{Targets: []AlarmTarget{{ID: "x", Kind: "ntfy", URL: "ftp://x"}}, Occasions: map[string]bool{"nope": true}}
	a.normalize()
	if err := a.validate(); err == nil || !strings.Contains(err.Error(), "Adresse") || !strings.Contains(err.Error(), "nope") {
		t.Errorf("%v", err)
	}
}

func TestTrafficAlarms(t *testing.T) {
	series := make([]analytics.Point, 60)
	for i := range series {
		series[i].Requests = 10
	}
	if spike, rate := trafficAlarms(series); spike != "" || rate != 0 {
		t.Errorf("ruhig: %q %v", spike, rate)
	}
	for i := 55; i < 60; i++ {
		series[i].Requests, series[i].S5xx = 500, 40
	}
	spike, rate := trafficAlarms(series)
	if !strings.Contains(spike, "Anfragen") || rate < 0.05 {
		t.Errorf("Sprung: %q %v", spike, rate)
	}
}
