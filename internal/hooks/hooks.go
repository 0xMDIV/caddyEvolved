// Package hooks hands events to listeners (J2): live subscribers and
// webhooks, which get them signed after the Standard Webhooks scheme and
// again later when the receiver was not reachable.
package hooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event types. TypeRequest is for live listeners only.
const (
	TypeSite        = "site.changed"
	TypeBlock       = "block" // refused requests of ten seconds together
	TypeBan         = "ban"
	TypeAttackStart = "attack.start"
	TypeAttackEnd   = "attack.end"
	TypeBackendDown = "backend.down"
	TypeBackendUp   = "backend.up"
	TypeBuild       = "build.done"
	TypeAgent       = "agent.run"
	TypeAlarm       = "alarm"
	TypeRequest     = "request"
	TypeTest        = "test"
)

// Types are the events a webhook can ask for.
var Types = []string{TypeSite, TypeBlock, TypeBan, TypeAttackStart, TypeAttackEnd, TypeBackendDown, TypeBackendUp, TypeBuild, TypeAgent, TypeAlarm}

// Event is what listeners get, as JSON.
type Event struct {
	ID       string    `json:"id"`
	Type     string    `json:"type"`
	Time     time.Time `json:"timestamp"`
	Instance string    `json:"instance,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	Data     any       `json:"data,omitempty"`
}

// Hook is one receiver.
type Hook struct {
	ID      string   `json:"id"`
	URL     string   `json:"url"`
	Types   []string `json:"types"`
	Enabled bool     `json:"enabled"`
	Secret  string   `json:"secret,omitempty"`
}

var reID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Validate names the first problem.
func (h Hook) Validate() error {
	u, err := url.Parse(h.URL)
	switch {
	case !reID.MatchString(h.ID):
		return errors.New("Bezeichnung: nur a-z, 0-9 und Bindestrich")
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || strings.ContainsAny(h.URL, " \r\n"):
		return errors.New("Adresse wie https://n8n.example.com/webhook/… angeben")
	case len(h.Types) == 0:
		return errors.New("mindestens ein Ereignis wählen")
	}
	for _, t := range h.Types {
		if !slices.Contains(Types, t) {
			return fmt.Errorf("unbekanntes Ereignis %q", t)
		}
	}
	if _, err := key(h.Secret); err != nil {
		return err
	}
	return nil
}

// NewSecret makes a signing secret.
func NewSecret() string {
	b := make([]byte, 24)
	rand.Read(b)
	return "whsec_" + base64.StdEncoding.EncodeToString(b)
}

func key(secret string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(k) < 16 || !strings.HasPrefix(secret, "whsec_") {
		return nil, errors.New("Signatur-Schlüssel: whsec_ und mindestens 16 Byte in Base64, oder leer lassen")
	}
	return k, nil
}

// Sign is the webhook-signature header of a message.
func Sign(secret, id string, at time.Time, body []byte) string {
	k, _ := key(secret)
	m := hmac.New(sha256.New, k)
	fmt.Fprintf(m, "%s.%d.", id, at.Unix())
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Status is the last delivery to a hook.
type Status struct {
	OK      time.Time `json:"ok,omitzero"`
	Error   string    `json:"error,omitempty"`
	Pending int       `json:"pending"`
}

type sub struct {
	ch    chan Event
	types []string
}

const maxPending = 500

// Hub distributes events. Publish never blocks.
type Hub struct {
	// Text translates the summary of an event before it leaves; optional.
	Text     func(string) string
	Instance string
	// Hooks returns the current receivers.
	Hooks func() []Hook
	// Failed is told when an event is given up for a hook.
	Failed func(h Hook, e Event, err error)
	// Retry are the waits between attempts.
	Retry []time.Duration

	mu     sync.Mutex
	subs   map[*sub]bool
	status map[string]*Status
	slots  chan struct{}
}

// New returns a hub.
func New(instance string, hooks func() []Hook) *Hub {
	return &Hub{Instance: instance, Hooks: hooks, Retry: []time.Duration{10 * time.Second, time.Minute, 10 * time.Minute, time.Hour, 3 * time.Hour},
		subs: map[*sub]bool{}, status: map[string]*Status{}, slots: make(chan struct{}, 8)}
}

// Listening reports whether a live subscriber wants typ.
func (h *Hub) Listening(typ string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if slices.Contains(s.types, typ) {
			return true
		}
	}
	return false
}

// Publish makes an event and hands it to everybody who wants it.
func (h *Hub) Publish(typ, summary string, data any) {
	e := h.event(typ, summary, data)
	h.mu.Lock()
	for s := range h.subs {
		if slices.Contains(s.types, typ) {
			select {
			case s.ch <- e:
			default: // too slow: it misses events
			}
		}
	}
	h.mu.Unlock()
	if typ == TypeRequest {
		return
	}
	for _, x := range h.Hooks() {
		if x.Enabled && slices.Contains(x.Types, typ) {
			h.queue(x, e)
		}
	}
}

func (h *Hub) event(typ, summary string, data any) Event {
	b := make([]byte, 12)
	rand.Read(b)
	if h.Text != nil {
		summary = h.Text(summary)
	}
	return Event{ID: "evt_" + hex.EncodeToString(b), Type: typ, Time: time.Now().UTC(), Instance: h.Instance, Summary: summary, Data: data}
}

// Subscribe returns a live feed of types; call cancel when done.
func (h *Hub) Subscribe(types []string, depth int) (<-chan Event, func()) {
	s := &sub{make(chan Event, depth), types}
	h.mu.Lock()
	h.subs[s] = true
	h.mu.Unlock()
	return s.ch, func() {
		h.mu.Lock()
		delete(h.subs, s)
		h.mu.Unlock()
	}
}

// Status returns what happened last at a hook.
func (h *Hub) Status(id string) Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.status[id]; s != nil {
		return *s
	}
	return Status{}
}

func (h *Hub) change(id string, f func(*Status)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status[id] == nil {
		h.status[id] = &Status{}
	}
	f(h.status[id])
}

func (h *Hub) queue(x Hook, e Event) {
	full := false
	h.change(x.ID, func(s *Status) {
		if full = s.Pending >= maxPending; full {
			s.Error = "zu viele wartende Ereignisse, neue verworfen"
		} else {
			s.Pending++
		}
	})
	if full {
		return
	}
	go func() {
		defer h.change(x.ID, func(s *Status) { s.Pending-- })
		for try := 0; ; try++ {
			h.slots <- struct{}{}
			err := h.Send(context.Background(), x, e)
			<-h.slots
			if err == nil {
				return
			}
			if try >= len(h.Retry) || errors.Is(err, errGone) {
				if h.Failed != nil {
					h.Failed(x, e, err)
				}
				return
			}
			time.Sleep(h.Retry[try])
			// The hook may have been changed or removed meanwhile.
			current := h.Hooks()
			i := slices.IndexFunc(current, func(n Hook) bool { return n.ID == x.ID && n.Enabled })
			if i < 0 {
				return
			}
			x = current[i]
		}
	}()
}

var errGone = errors.New("HTTP 410: Empfänger will nichts mehr")

var client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Test sends a test event once and waits for the answer.
func (h *Hub) Test(ctx context.Context, x Hook) error {
	return h.Send(ctx, x, h.event(TypeTest, "Test von caddyEvolved", nil))
}

// Send delivers one event once.
func (h *Hub) Send(ctx context.Context, x Hook, e Event) (err error) {
	defer func() {
		h.change(x.ID, func(s *Status) {
			if err == nil {
				s.OK, s.Error = time.Now().UTC(), ""
			} else {
				s.Error = err.Error()
			}
		})
	}()
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	now := time.Now()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "caddyEvolved")
	req.Header.Set("Webhook-Id", e.ID)
	req.Header.Set("Webhook-Timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("Webhook-Signature", Sign(x.Secret, e.ID, now, body))
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address may hold a secret path
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusGone:
		return errGone
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
