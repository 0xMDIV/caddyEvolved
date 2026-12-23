package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/i18n"
	"caddyevolved/internal/ai"
	"caddyevolved/internal/events"
	"caddyevolved/internal/selfupdate"
	"caddyevolved/internal/webpush"
)

// Web push (J5): alarms and proposals of the agent on the phone.

const (
	pushTarget     = "push" // the pseudo alarm target
	maxPushDevices = 20
)

type pushDevice struct {
	ID      string               `json:"id"`
	Name    string               `json:"name"`
	Lang    string               `json:"lang,omitempty"`
	Created time.Time            `json:"created"`
	Sub     webpush.Subscription `json:"sub"`
}

type pushConfig struct {
	Key     string       `json:"key"`
	Devices []pushDevice `json:"devices"`
}

type pushState struct {
	mu     sync.Mutex
	client *http.Client // swapped in tests
}

// pushMessage is what ui/public/sw.js shows.
type pushMessage struct {
	Title   string            `json:"title"`
	Body    string            `json:"body"`
	Tag     string            `json:"tag"`
	URL     string            `json:"url"`
	Decide  string            `json:"decide,omitempty"` // proposal endpoint for the buttons
	Actions []pushAction      `json:"actions,omitempty"`
	Text    map[string]string `json:"text,omitempty"`
}

type pushAction struct {
	Action string `json:"action"`
	Title  string `json:"title"`
}

func (s *Server) pushFile() string { return filepath.Join(s.Paths.Etc, "push.json") }

func (s *Server) readPush() pushConfig {
	var c pushConfig
	if data, err := os.ReadFile(s.pushFile()); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	return c
}

func (s *Server) loadPush() pushConfig {
	s.push.mu.Lock()
	defer s.push.mu.Unlock()
	return s.readPush()
}

func (s *Server) changePush(f func(*pushConfig) error) error {
	s.push.mu.Lock()
	defer s.push.mu.Unlock()
	c := s.readPush()
	if err := f(&c); err != nil {
		return err
	}
	return writeFileAtomic(s.pushFile(), c)
}

// alarmTargets are the configured targets and, with devices signed up, push.
func (s *Server) alarmTargets(cfg AlarmSettings) []AlarmTarget {
	if len(s.loadPush().Devices) == 0 {
		return cfg.Targets
	}
	return append(slices.Clone(cfg.Targets), AlarmTarget{ID: pushTarget, Kind: pushTarget})
}

func (s *Server) pushAlarm(ctx context.Context, m alarmMessage) error {
	icon := "⚠️ "
	if m.OK {
		icon = "✅ "
	}
	msg := pushMessage{Tag: m.Kind + "|" + m.Subject, URL: "/"}
	switch m.Kind {
	case AlarmAgent:
		msg.URL = "/agent"
	case AlarmAttack:
		msg.URL = "/firewall"
	}
	return s.pushAll(ctx, func(lang string) pushMessage {
		msg := msg
		msg.Title = icon + i18n.ServerText(lang, m.Summary)
		msg.Body = clipRunes(strings.TrimSpace(m.Host+"\n"+i18n.ServerText(lang, m.Detail)), 600)
		return msg
	})
}

// pushAll sends to every device and forgets those that signed off.
func (s *Server) pushAll(ctx context.Context, build func(lang string) pushMessage) error {
	c := s.loadPush()
	client := s.push.client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	errs := make([]error, len(c.Devices))
	var wg sync.WaitGroup
	for n, d := range c.Devices {
		wg.Go(func() {
			m := build(d.Lang)
			data, err := json.Marshal(m)
			for ; err == nil && len(data) > webpush.MaxPayload; data, err = json.Marshal(m) {
				m.Body = clipRunes(m.Body, len([]rune(m.Body))/2)
				m.Title = clipRunes(m.Title, 200)
				if len(m.Body) < 10 {
					break
				}
			}
			if err == nil {
				err = webpush.Send(ctx, client, d.Sub, c.Key, "https://github.com/"+selfupdate.Repo, data, ai.AgentProposalTTL, true)
			}
			if err != nil {
				errs[n] = fmt.Errorf("%s: %w", d.Name, err)
			}
		})
	}
	wg.Wait()
	gone := map[string]bool{}
	for n, err := range errs {
		if errors.Is(err, webpush.ErrGone) {
			gone[c.Devices[n].ID], errs[n] = true, nil
		}
	}
	if len(gone) > 0 {
		_ = s.changePush(func(c *pushConfig) error {
			c.Devices = slices.DeleteFunc(c.Devices, func(d pushDevice) bool { return gone[d.ID] })
			return nil
		})
	}
	return errors.Join(errs...)
}

// pushProposals asks for each open proposal of an agent run. Approving in
// the notification is offered only where it shows the whole change and the
// change removes no protection.
func (s *Server) pushProposals(c *ai.Chat) {
	if len(s.loadPush().Devices) == 0 {
		return
	}
	var open []ai.Proposal
	for _, p := range c.Proposals {
		if p.State == ai.StatePending {
			open = append(open, p)
		}
	}
	if len(open) == 0 {
		return
	}
	link := "/ai?chat=" + c.ID
	var builds []func(string) pushMessage
	if len(open) > 5 {
		builds = append(builds, func(lang string) pushMessage {
			return pushMessage{Title: i18n.T(lang, "push.proposals", map[string]any{"count": len(open)}), Tag: "chat|" + c.ID, URL: link}
		})
	} else {
		for _, p := range open {
			args := string(p.Args)
			t, known := mcpToolByName(p.Tool)
			buttons := known && len(args) <= 300 && s.agentRisk(t, toolArgs(p.Args)) != RiskNever
			builds = append(builds, func(lang string) pushMessage {
				tr := func(k string) string { return i18n.T(lang, "push."+k, nil) }
				m := pushMessage{Title: i18n.T(lang, "push.proposal", map[string]any{"tool": p.Tool}), Tag: "proposal|" + p.ID, URL: link,
					// The change itself first: the text below comes from the AI.
					Body: clipRunes(args, 300) + "\n" + clipRunes(p.Summary, 400)}
				if buttons {
					m.Decide = "/api/ai/chats/" + c.ID + "/proposals/" + p.ID
					m.Actions = []pushAction{{"approve", tr("approve")}, {"reject", tr("reject")}}
					m.Text = map[string]string{"approved": tr("approved"), "rejected": tr("rejected"), "failed": tr("failed"), "login": tr("login"), "running": tr("running")}
				}
				return m
			})
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, b := range builds {
			if err := s.pushAll(ctx, b); err != nil {
				s.Events.Record(events.Event{Kind: events.KindBackground, Step: "push", OK: false, Summary: "Vorschlag des Agents nicht zugestellt", Error: errText(err)})
			}
		}
	}()
}

func (s *Server) handlePushGet(w http.ResponseWriter, r *http.Request) {
	c := s.loadPush()
	if c.Key == "" {
		err := s.changePush(func(p *pushConfig) (err error) {
			if p.Key == "" {
				p.Key, err = webpush.NewKey()
			}
			c = *p
			return err
		})
		if err != nil {
			s.fail(w, r, err, 0)
			return
		}
	}
	pub, err := webpush.PublicKey(c.Key)
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	devices := make([]map[string]any, 0, len(c.Devices))
	for _, d := range c.Devices {
		devices = append(devices, map[string]any{"id": d.ID, "name": d.Name, "created": d.Created})
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": pub, "devices": devices})
}

func (s *Server) handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string               `json:"name"`
		Sub  webpush.Subscription `json:"subscription"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if err := in.Sub.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", errText(err))
		return
	}
	id := make([]byte, 6)
	rand.Read(id)
	d := pushDevice{ID: hex.EncodeToString(id), Name: clipRunes(strings.TrimSpace(in.Name), 60), Lang: i18n.Default.Match(r.Header.Get("X-CaddyEvolved-Lang")), Created: time.Now().UTC(), Sub: in.Sub}
	if d.Name == "" {
		d.Name = "Browser"
	}
	err := s.changePush(func(c *pushConfig) error {
		c.Devices = slices.DeleteFunc(c.Devices, func(x pushDevice) bool { return x.Sub.Endpoint == in.Sub.Endpoint })
		if len(c.Devices) >= maxPushDevices {
			return fmt.Errorf("höchstens %d Geräte", maxPushDevices)
		}
		c.Devices = append(c.Devices, d)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "push", OK: true, Summary: "Push-Gerät angemeldet: " + d.Name})
	writeJSON(w, http.StatusOK, map[string]any{"id": d.ID})
}

func (s *Server) handlePushDelete(w http.ResponseWriter, r *http.Request) {
	err := s.changePush(func(c *pushConfig) error {
		n := len(c.Devices)
		c.Devices = slices.DeleteFunc(c.Devices, func(d pushDevice) bool { return d.ID == r.PathValue("id") })
		if len(c.Devices) == n {
			return os.ErrNotExist
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "Dieses Gerät ist nicht angemeldet")
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "push", OK: true, Summary: "Push-Gerät entfernt"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePushTest(w http.ResponseWriter, r *http.Request) {
	if len(s.loadPush().Devices) == 0 {
		writeErr(w, http.StatusBadRequest, "no_target", "Noch kein Gerät angemeldet")
		return
	}
	err := s.pushAll(r.Context(), func(lang string) pushMessage {
		return pushMessage{Title: "caddyEvolved", Body: i18n.T(lang, "push.test", nil), Tag: "test", URL: "/settings"}
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "push_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
