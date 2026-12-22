package hooks

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// The example of the Standard Webhooks libraries.
func TestSign(t *testing.T) {
	got := Sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", time.Unix(1614265330, 0), []byte(`{"test": 2432232314}`))
	if got != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Error(got)
	}
}

func TestDeliverRetrySignature(t *testing.T) {
	var mu sync.Mutex
	var ids []string
	done := make(chan Event, 10)
	secret := NewSecret()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		ids = append(ids, r.Header.Get("Webhook-Id"))
		n := len(ids)
		mu.Unlock()
		if n < 3 {
			w.WriteHeader(502)
			return
		}
		at, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
		if r.Header.Get("Webhook-Signature") != Sign(secret, r.Header.Get("Webhook-Id"), time.Unix(at, 0), b) {
			t.Error("Signatur falsch")
		}
		var e Event
		json.Unmarshal(b, &e)
		done <- e
	}))
	defer srv.Close()
	hook := Hook{ID: "n8n", URL: srv.URL, Types: []string{TypeBan}, Enabled: true, Secret: secret}
	if err := hook.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New("pve", func() []Hook {
		return []Hook{hook, {ID: "aus", URL: srv.URL, Types: []string{TypeBan}, Secret: secret}}
	})
	h.Retry = []time.Duration{time.Millisecond, time.Millisecond}
	live, cancel := h.Subscribe([]string{TypeBan, TypeRequest}, 4)
	h.Publish(TypeSite, "nicht gewählt", nil)
	h.Publish(TypeBan, "gesperrt", map[string]string{"ip": "203.0.113.5"})
	h.Publish(TypeRequest, "", nil)
	select {
	case e := <-done:
		if e.Type != TypeBan || e.Instance != "pve" || e.Data.(map[string]any)["ip"] != "203.0.113.5" {
			t.Errorf("%+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nicht angekommen")
	}
	mu.Lock()
	if len(ids) != 3 || ids[0] != ids[2] {
		t.Error(ids)
	}
	mu.Unlock()
	if a, b := <-live, <-live; a.Type != TypeBan || b.Type != TypeRequest || !h.Listening(TypeRequest) {
		t.Errorf("%+v %+v", a, b)
	}
	cancel()
	if h.Listening(TypeRequest) {
		t.Error("abgemeldet, aber noch dabei")
	}
}

func TestGiveUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	hook := Hook{ID: "x", URL: srv.URL, Types: []string{TypeBan}, Enabled: true, Secret: NewSecret()}
	h := New("", func() []Hook { return []Hook{hook} })
	h.Retry = []time.Duration{time.Millisecond}
	failed := make(chan error, 1)
	h.Failed = func(_ Hook, _ Event, err error) { failed <- err }
	h.Publish(TypeBan, "", nil)
	select {
	case err := <-failed:
		if err.Error() != "HTTP 500" || h.Status("x").Error != "HTTP 500" {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nie aufgegeben")
	}
}
