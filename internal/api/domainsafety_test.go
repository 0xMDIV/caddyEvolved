package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"caddyevolved/internal/certs"
	"caddyevolved/internal/cloudflare"
	"caddyevolved/internal/sites"
)

func jsonCall(h http.HandlerFunc, method, body string, path map[string]string) (int, string) {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	for k, v := range path {
		req.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Code, rec.Body.String()
}

// Acceptance H2: a foreign certificate is reported exactly once; those
// there before, own ones and allowed issuers are not.
func TestCTWatch(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	if _, err := s.Sites.Upsert(t.Context(), sites.Site{Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: sites.TLSAuto, Enabled: true}, true, s.siteCommit(&reloaded)); err != nil {
		t.Fatal(err)
	}
	var sent []alarmMessage
	s.alarms.send = func(_ context.Context, _ AlarmTarget, m alarmMessage) error { sent = append(sent, m); return nil }
	os.WriteFile(s.alarmFile(), []byte(`{"targets":[{"id":"x","kind":"webhook","url":"http://x"}],"occasions":{"foreign-cert":true},"cooldownMin":5}`), 0o600)
	row := func(serial, issuer string) string {
		return `{"id":1,"issuer_name":"C=US, O=` + issuer + `, CN=X","common_name":"a.example.com","name_value":"a.example.com","serial_number":"` + serial + `","not_before":"2026-12-01T00:00:00","not_after":"2099-01-01T00:00:00"}`
	}
	rows := []string{row("01", "Old CA")}
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(502)
			return
		}
		io.WriteString(w, "["+strings.Join(rows, ",")+"]")
	}))
	defer srv.Close()
	s.ctURL = srv.URL + "/"
	if c, _ := jsonCall(s.handleCTCheck, "POST", "", nil); c != 409 {
		t.Errorf("ausgeschaltet: %d", c)
	}
	if c, b := jsonCall(s.handleCTSave, "PUT", `{"enabled":true,"trustIssuers":["Edge CA"]}`, nil); c != 200 || !strings.Contains(b, `"domains":["example.com"]`) {
		t.Fatal(c, b)
	}
	if c, _ := jsonCall(s.handleCTSave, "PUT", `{"enabled":true,"domains":["x y"]}`, nil); c != 422 {
		t.Error("ungültige Domain angenommen")
	}
	state := func(serial string) string {
		if c := s.loadCTState().Certs[serial]; c != nil {
			return c.State
		}
		return ""
	}
	check := func() { s.checkCT(t.Context()) }
	check()
	fail = true
	check()
	if s.loadCTState().Error == "" {
		t.Error("Fehler nicht gespeichert")
	}
	fail = false
	st := s.loadCTState()
	st.Own["2b"] = time.Now().Add(time.Hour) // renewed meanwhile, no longer in storage
	s.saveCTState(st)
	rows = append(rows, row("2B", "Let's Encrypt"), row("03", "Edge CA"), row("04", "Evil CA"))
	check()
	check()
	for serial, want := range map[string]string{"1": ctBefore, "2b": ctOwn, "3": ctTrusted, "4": ctForeign} {
		if got := state(serial); got != want {
			t.Errorf("%s: %q, erwartet %q", serial, got, want)
		}
	}
	for i := 0; i < 100 && len(sent) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if len(sent) != 1 || sent[0].Kind != AlarmForeignCert || !strings.Contains(sent[0].Detail, "Evil CA") {
		t.Errorf("Meldungen: %+v", sent)
	}
	if c, _ := jsonCall(s.handleCTKnown, "POST", "", map[string]string{"serial": "4"}); c != 200 || state("4") != ctKnown {
		t.Error("nicht bestätigt")
	}
	check()
	if state("4") != ctKnown {
		t.Error("Bestätigung vergessen")
	}
}

func TestStrayRecords(t *testing.T) {
	list := []sites.Site{{ID: "a", Domains: []string{"a.example.com", "www.example.com"}}, {ID: "w", Domains: []string{"*.lab.example.com"}}}
	records := []cloudflare.Record{
		{Type: "A", Name: "a.example.com", Content: "203.0.113.1", Proxied: true},
		{Type: "CNAME", Name: "www.example.com", Content: "a.example.com"},
		{Type: "CNAME", Name: "old.example.com", Content: "www.example.com", Proxied: true},
		{Type: "A", Name: "x.lab.example.com", Content: "203.0.113.1", Proxied: true},
		{Type: "A", Name: "*.lab.example.com", Content: "203.0.113.1", Proxied: true},
		{Type: "A", Name: "mail.example.com", Content: "198.51.100.1"},
		{Type: "TXT", Name: "example.com", Content: "x"},
	}
	here := func(a netip.Addr) bool { return a.String() == "203.0.113.1" }
	o, e := strayRecords(records, here, "203.0.113.1", list)
	if len(o) != 1 || o[0].Name != "old.example.com" || len(e) != 1 || e[0].Name != "www.example.com" {
		t.Errorf("%+v %+v", o, e)
	}
}

func TestWantedCAs(t *testing.T) {
	have := []certs.Cert{{Source: "zerossl", Domains: []string{"*.example.com"}}, {Source: "letsencrypt", Staging: true, Domains: []string{"a.example.com"}}, {Source: "letsencrypt", Domains: []string{"example.org"}}}
	if cas, wild := wantedCAs("example.com", have); !wild || !slices.Equal(cas, []string{"sectigo.com"}) {
		t.Error(cas, wild)
	}
	if cas, _ := wantedCAs("neu.example", nil); !slices.Equal(cas, []string{"letsencrypt.org"}) {
		t.Error(cas)
	}
}

// Acceptance H3: "set CAA" adds the right record and nothing twice.
func TestSetCAA(t *testing.T) {
	s, _ := presetServer(t)
	var reloaded bool
	s.Sites.Upsert(t.Context(), sites.Site{Domains: []string{"a.example.com"}, Mode: sites.ModeProxy, Upstreams: []string{"127.0.0.1:1"}, TLS: sites.TLSAuto, Enabled: true}, true, s.siteCommit(&reloaded))
	var posted []map[string]any
	existing := `[]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones":
			io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.com"}]}`)
		case r.URL.Path == "/zones/z1/dns_records" && r.Method == "POST":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			posted = append(posted, b)
			io.WriteString(w, `{"success":true,"result":{}}`)
		case r.URL.Path == "/zones/z1/dns_records" && r.URL.Query().Get("type") == "CAA":
			io.WriteString(w, `{"success":true,"result":`+existing+`}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s.cloudflareAPI = srv.URL
	path := map[string]string{"domain": "example.com"}
	if c, _ := jsonCall(s.handleSetCAA, "POST", "{}", path); c != 409 {
		t.Errorf("ohne Zugang: %d", c)
	}
	cloudflare.SaveConfig(s.cloudflareFile(), cloudflare.Config{APIToken: "tok"})
	if c, _ := jsonCall(s.handleSetCAA, "POST", "{}", map[string]string{"domain": "fremd.example"}); c != 404 {
		t.Errorf("fremde Domain: %d", c)
	}
	if c, b := jsonCall(s.handleSetCAA, "POST", "{}", path); c != 200 || len(posted) != 1 {
		t.Fatal(c, b, posted)
	}
	d := posted[0]["data"].(map[string]any)
	if posted[0]["type"] != "CAA" || posted[0]["name"] != "example.com" || d["tag"] != "issue" || d["value"] != "letsencrypt.org" {
		t.Errorf("%v", posted[0])
	}
	existing = `[{"data":{"flags":0,"tag":"issue","value":"letsencrypt.org"}},{"data":{"flags":0,"tag":"issuewild","value":";"}}]`
	posted = nil
	if c, _ := jsonCall(s.handleSetCAA, "POST", "{}", path); c != 200 || len(posted) != 1 || posted[0]["data"].(map[string]any)["tag"] != "issuewild" {
		t.Errorf("%v", posted)
	}
}
