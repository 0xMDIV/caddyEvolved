package api

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/autoban"
	"caddyevolved/internal/hooks"
	"caddyevolved/internal/sites"
)

// Acceptance J2: a webhook gets a signed JSON event for an automatic ban.
func TestWebhookOnBan(t *testing.T) {
	s, tok := presetServer(t)
	s.Bans = autoban.Open(filepath.Join(t.TempDir(), "bans.json"))
	s.Bans.Configure(sites.Firewall{Enabled: true, AutoBan: sites.AutoBan{Enabled: true, Hours: 1}}, nil)
	s.Bans.OnBan(s.publishBan)

	got := make(chan hooks.Event, 10)
	secret := ""
	n8n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		at, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
		if secret == "" || r.Header.Get("Webhook-Signature") != hooks.Sign(secret, r.Header.Get("Webhook-Id"), time.Unix(at, 0), b) {
			t.Error("Signatur falsch")
		}
		var e hooks.Event
		json.Unmarshal(b, &e)
		got <- e
	}))
	defer n8n.Close()
	save := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		s.handleWebhooksSave(rec, httptest.NewRequest("PUT", "/api/webhooks", strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	hook := `{"hooks":[{"id":"n8n","url":"` + n8n.URL + `","types":["ban","site.changed","backend.down","backend.up","block"],"enabled":true}]}`
	c, b := save(hook)
	var resp struct{ NewSecrets map[string]string }
	json.Unmarshal([]byte(b), &resp)
	if secret = resp.NewSecrets["n8n"]; c != 200 || secret == "" {
		t.Fatal(c, b)
	}
	if c, b := save(hook); c != 200 || strings.Contains(b, secret) || strings.Contains(b, "whsec_") {
		t.Error("Schlüssel bleibt und wird nicht mehr gezeigt:", c, b)
	}
	if c, _ := save(`{"hooks":[{"id":"x","url":"file:///etc/passwd","types":["ban"]}]}`); c != 400 {
		t.Error("Adresse angenommen", c)
	}
	next := func(typ string) hooks.Event {
		t.Helper()
		select {
		case e := <-got:
			if e.Type != typ {
				t.Fatalf("%s statt %s", e.Type, typ)
			}
			return e
		case <-time.After(5 * time.Second):
			t.Fatal(typ + " kam nicht an")
		}
		return hooks.Event{}
	}
	entry := accesslog.Entry{TS: time.Now(), IP: "203.0.113.5", Host: "a.example.com", Method: "GET", URI: "/.env", Status: 403, Block: autoban.ReasonTrap}
	s.Bans.Observe(entry)
	if e := next(hooks.TypeBan); e.Data.(map[string]any)["ip"] != "203.0.113.5" {
		t.Errorf("%+v", e)
	}
	s.streamObserve(entry)
	s.streamObserve(entry)
	s.flushBlocks()
	if e := next(hooks.TypeBlock); e.Data.(map[string]any)["count"] != 2.0 {
		t.Errorf("%+v", e)
	}
	s.flushBlocks() // nothing new, no event
	s.alarm(AlarmBackend, "a", true, "", "")
	for range 2 {
		s.alarm(AlarmBackend, "a", false, "a nicht erreichbar", "refused")
	}
	next(hooks.TypeBackendDown)
	s.alarm(AlarmBackend, "a", true, "a wieder da", "")
	next(hooks.TypeBackendUp)
	s.recordSite("a", "a", "geändert", nil)
	next(hooks.TypeSite)

	// The same events live, with single requests.
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	stream := func(types, tok string) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+"/api/stream?types="+types, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for types, want := range map[string]int{"ban": 401, "quatsch": 400} {
		tk := tok
		if want == 401 {
			tk = ""
		}
		r := stream(types, tk)
		r.Body.Close()
		if r.StatusCode != want {
			t.Errorf("%s: %d", types, r.StatusCode)
		}
	}
	r := stream("request", tok)
	defer r.Body.Close()
	entry.Country = "FR"
	s.streamObserve(entry)
	old := entry
	old.TS, old.Country = time.Now().Add(-time.Hour), "US"
	s.streamObserve(old)
	lines := bufio.NewScanner(r.Body)
	for lines.Scan() {
		if d, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
			if !strings.Contains(d, `"country":"FR"`) || !strings.Contains(d, `"block":"trap"`) {
				t.Error(d)
			}
			break
		}
	}
	// Webhooks are changed in the web interface only.
	req, _ := http.NewRequest("PUT", srv.URL+"/api/webhooks", strings.NewReader(hook))
	req.Header.Set("Authorization", "Bearer "+tok)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("Token: %v %v", resp, err)
	}
	req, _ = http.NewRequest("PUT", srv.URL+"/api/webhooks", strings.NewReader(hook))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 401 {
		t.Errorf("ohne Anmeldung: %v %v", resp, err)
	}
}
