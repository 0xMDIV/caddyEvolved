package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"caddyevolved/i18n"
	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/buildinfo"
	"caddyevolved/internal/certs"
	"caddyevolved/internal/events"
	"caddyevolved/internal/history"
	"caddyevolved/internal/mqtt"
	"caddyevolved/internal/sites"
)

// Home Assistant over MQTT discovery (J1): one device for caddyEvolved, one
// per site. Everything is read-only until Control is switched on.

// hassConfig lives in /etc/caddyevolved/homeassistant.json (0600).
type hassConfig struct {
	Enabled  bool   `json:"enabled"`
	URL      string `json:"url"` // mqtt://host:1883
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	CA       string `json:"ca,omitempty"`
	// Prefix is Home Assistant's discovery prefix, Node the own topic; two
	// caddyEvolved on one broker need different nodes.
	Prefix string `json:"prefix,omitempty"`
	Node   string `json:"node,omitempty"`
	// Control adds switches: whoever may write to the broker can then switch
	// sites, the maintenance mode and the agent's emergency stop.
	Control bool `json:"control"`
	// Lang names the entities.
	Lang string `json:"lang,omitempty"`
	// PasswordSet is the read view of Password.
	PasswordSet bool `json:"passwordSet,omitempty"`
}

var reHassTopic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

func (c *hassConfig) normalize() {
	c.URL, c.User, c.CA = strings.TrimSpace(c.URL), strings.TrimSpace(c.User), strings.TrimSpace(c.CA)
	if c.Prefix = strings.TrimSpace(c.Prefix); c.Prefix == "" {
		c.Prefix = "homeassistant"
	}
	if c.Node = strings.TrimSpace(c.Node); c.Node == "" {
		c.Node = "caddyevolved"
	}
	if !i18n.Default.Has(c.Lang) {
		c.Lang = i18n.Source
	}
}

func (c hassConfig) validate() error {
	if !reHassTopic.MatchString(c.Prefix) || !reHassTopic.MatchString(c.Node) || c.Prefix == c.Node {
		return errors.New("Präfix und Kennung: Buchstaben, Ziffern, - und _, beide verschieden")
	}
	if c.Enabled || c.URL != "" {
		_, _, err := mqtt.ParseURL(c.URL)
		return err
	}
	return nil
}

func (s *Server) hassFile() string { return filepath.Join(s.Paths.Etc, "homeassistant.json") }

func (s *Server) loadHass() hassConfig {
	var c hassConfig
	if data, err := os.ReadFile(s.hassFile()); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	c.normalize()
	return c
}

// hassState is the running connection.
type hassState struct {
	mu        sync.Mutex
	connected bool
	lastErr   string
	wake      chan struct{}
	rate      rateWindow
}

func (h *hassState) set(connected bool, err error) {
	h.mu.Lock()
	h.connected, h.lastErr = connected, errText(err)
	h.mu.Unlock()
}

func (h *hassState) waker() chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.wake == nil {
		h.wake = make(chan struct{}, 1)
	}
	return h.wake
}

// nudge makes the loop look again at once.
func (h *hassState) nudge() {
	select {
	case h.waker() <- struct{}{}:
	default:
	}
}

// rateWindow counts requests and refusals of the last minute.
type rateWindow struct {
	mu    sync.Mutex
	slots [6]struct {
		at            int64
		total, blocks int
	}
}

func (r *rateWindow) observe(e accesslog.Entry) {
	at := e.TS.Unix() / 10
	r.mu.Lock()
	defer r.mu.Unlock()
	s := &r.slots[at%6]
	if s.at > at {
		return
	}
	if s.at != at {
		s.at, s.total, s.blocks = at, 0, 0
	}
	s.total++
	if e.Block != "" {
		s.blocks++
	}
}

func (r *rateWindow) perMinute(now time.Time) (total, blocks int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.slots {
		if age := now.Unix()/10 - s.at; age >= 0 && age < 6 {
			total, blocks = total+s.total, blocks+s.blocks
		}
	}
	return total, blocks
}

// ---------- What Home Assistant sees ----------

type hassSite struct {
	Enabled     string  `json:"enabled"`
	Maintenance string  `json:"maintenance"`
	Backend     *string `json:"backend"`
	CertDays    *int    `json:"cert_days"`
}

type hassSnapshot struct {
	Requests  int                 `json:"requests"`
	Blocked   int                 `json:"blocked"`
	Attack    string              `json:"attack"`
	Bans      int                 `json:"bans"`
	Agent     string              `json:"agent"`
	AgentStop string              `json:"agent_stop"`
	Sites     map[string]hassSite `json:"sites"`
}

func onOff(v bool) string {
	if v {
		return "ON"
	}
	return "OFF"
}

func (s *Server) hassSnapshot(list []sites.Site) hassSnapshot {
	total, blocked := s.hass.rate.perMinute(time.Now())
	out := hassSnapshot{Requests: total, Blocked: blocked, Sites: map[string]hassSite{}}
	if s.Bans != nil {
		out.Bans = len(s.Bans.Active())
	}
	s.defense.mu.Lock()
	out.Attack = onOff(s.defense.incident != nil)
	s.defense.mu.Unlock()

	cfg := s.loadAgentConfig()
	out.AgentStop = onOff(cfg.Stopped)
	st := s.agentStateOf()
	st.mu.Lock()
	running := len(st.running)
	st.mu.Unlock()
	switch {
	case cfg.Stopped:
		out.Agent = "stopped"
	case running > 0:
		out.Agent = "running"
	case !cfg.Enabled:
		out.Agent = "off"
	default:
		out.Agent = "idle"
	}

	backends := map[string]string{}
	for _, b := range s.Backends.List() {
		backends[b.Site] = b.State
	}
	have, _ := certs.List(s.Paths.CaddyStorage)
	for _, x := range list {
		h := hassSite{Enabled: onOff(x.Enabled), Maintenance: onOff(x.Maintenance != nil && x.Maintenance.Enabled)}
		if b := backends[x.ID]; b != "" && b != "unknown" {
			v := onOff(b != "down")
			h.Backend = &v
		}
		if x.TLS != sites.TLSOff {
			for _, c := range have {
				if siteCovers(x, c.Domains) {
					// The certificate that runs out first counts, but a renewed
					// one replaces its older twin.
					if d := int(time.Until(c.NotAfter).Hours() / 24); h.CertDays == nil || d > *h.CertDays {
						h.CertDays = &d
					}
				}
			}
		}
		out.Sites[x.ID] = h
	}
	return out
}

// hassEntities are the discovery messages by topic.
func hassEntities(c hassConfig, list []sites.Site) map[string][]byte {
	out := map[string][]byte{}
	t := func(key string) string { return i18n.T(c.Lang, "hass."+key, nil) }
	mainDevice := map[string]any{"identifiers": []string{c.Node}, "name": "caddyEvolved", "manufacturer": "caddyEvolved", "sw_version": buildinfo.Version}
	add := func(component, object, value string, device map[string]any, extra map[string]any) {
		id := c.Node + "_" + object
		msg := map[string]any{
			"unique_id": id, "device": device, "state_topic": c.Node + "/state",
			"value_template": "{{ value_json" + value + " }}", "availability_topic": c.Node + "/status",
		}
		for k, v := range extra {
			msg[k] = v
		}
		data, _ := json.Marshal(msg)
		out[c.Prefix+"/"+component+"/"+c.Node+"/"+object+"/config"] = data
	}
	// toggle is a switch with Control, otherwise only shown.
	toggle := func(object, value, command string, device map[string]any, name, icon string) {
		extra := map[string]any{"name": name, "icon": icon}
		component := "binary_sensor"
		if c.Control {
			component = "switch"
			extra["command_topic"] = c.Node + "/" + command + "/set"
		}
		add(component, object, value, device, extra)
	}
	rate := func(object, value, name, icon string) {
		add("sensor", object, value, mainDevice, map[string]any{"name": name, "icon": icon, "unit_of_measurement": "/min", "state_class": "measurement"})
	}
	rate("requests", ".requests", t("requests"), "mdi:swap-horizontal")
	rate("blocked", ".blocked", t("blocked"), "mdi:shield-check")
	add("binary_sensor", "attack", ".attack", mainDevice, map[string]any{"name": t("attack"), "device_class": "safety"})
	add("sensor", "bans", ".bans", mainDevice, map[string]any{"name": t("bans"), "icon": "mdi:cancel", "state_class": "measurement"})
	add("sensor", "agent", ".agent", mainDevice, map[string]any{"name": t("agent"), "icon": "mdi:robot", "device_class": "enum", "options": []string{"off", "idle", "running", "stopped"}})
	toggle("agent_stop", ".agent_stop", "agent/stop", mainDevice, t("agentStop"), "mdi:alert-octagon")

	for _, x := range list {
		name := x.ID
		if len(x.Domains) > 0 {
			name = x.Domains[0]
		}
		device := map[string]any{"identifiers": []string{c.Node + "_site_" + x.ID}, "name": name, "manufacturer": "caddyEvolved", "via_device": c.Node}
		// A site deleted a moment ago is missing in the state.
		value := func(field string) string { return ".sites.get('" + x.ID + "', {}).get('" + field + "')" }
		object := func(field string) string { return "site_" + x.ID + "_" + field }
		toggle(object("enabled"), value("enabled"), "site/"+x.ID+"/enabled", device, t("enabled"), "mdi:web")
		if x.Mode != sites.ModeRedirect {
			toggle(object("maintenance"), value("maintenance"), "site/"+x.ID+"/maintenance", device, t("maintenance"), "mdi:wrench")
		}
		if x.Mode == sites.ModeProxy {
			add("binary_sensor", object("backend"), value("backend"), device, map[string]any{"name": t("backend"), "device_class": "connectivity"})
		}
		if x.TLS != sites.TLSOff {
			add("sensor", object("cert_days"), value("cert_days"), device, map[string]any{"name": t("certDays"), "icon": "mdi:certificate", "unit_of_measurement": "d", "device_class": "duration"})
		}
	}
	return out
}

// ---------- Connection ----------

type hassMessage struct {
	topic, payload string
}

func (s *Server) hassLoop(ctx context.Context) {
	wake := s.hass.waker()
	wait := 5 * time.Second
	for {
		cfg := s.loadHass()
		if cfg.Enabled {
			started := time.Now()
			err := s.hassRun(ctx, cfg, wake)
			if ctx.Err() != nil {
				return
			}
			s.hass.set(false, err)
			if err == nil {
				continue // settings changed
			}
			if time.Since(started) > time.Minute {
				wait = 5 * time.Second
			}
		} else {
			s.hass.set(false, nil)
			wait = time.Hour
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
			wait = 5 * time.Second
		case <-time.After(wait):
			wait = min(2*wait, 5*time.Minute)
		}
	}
}

// hassTopics remembers what was announced, so entities of deleted sites
// disappear even after a restart.
func (s *Server) hassTopicsFile() string {
	return filepath.Join(s.Paths.StateDir, "homeassistant-topics.json")
}

func (s *Server) announce(c *mqtt.Conn, want map[string][]byte, force bool, sent map[string][]byte) error {
	var known []string
	if data, err := os.ReadFile(s.hassTopicsFile()); err == nil {
		_ = json.Unmarshal(data, &known)
	}
	changed := false
	for _, topic := range known {
		if _, ok := want[topic]; !ok {
			if err := c.Publish(topic, nil, true); err != nil {
				return err
			}
			delete(sent, topic)
			changed = true
		}
	}
	var topics []string
	for topic, data := range want {
		topics = append(topics, topic)
		if !force && bytes.Equal(sent[topic], data) {
			continue
		}
		if err := c.Publish(topic, data, true); err != nil {
			return err
		}
		sent[topic] = data
		changed = true
	}
	if changed {
		slices.Sort(topics)
		data, _ := json.Marshal(topics)
		return os.WriteFile(s.hassTopicsFile(), data, 0o644)
	}
	return nil
}

// hassRun holds one connection until it breaks (error) or the settings
// change (nil).
func (s *Server) hassRun(ctx context.Context, cfg hassConfig, wake <-chan struct{}) error {
	inbox := make(chan hassMessage, 32)
	birth := cfg.Prefix + "/status"
	c, err := mqtt.Dial(ctx, mqtt.Options{
		URL: cfg.URL, User: cfg.User, Password: cfg.Password, CA: cfg.CA, ClientID: cfg.Node,
		WillTopic: cfg.Node + "/status", WillPayload: "offline",
		OnMessage: func(topic string, payload []byte, retained bool) {
			if retained {
				return // an old command, not one given now
			}
			select {
			case inbox <- hassMessage{topic, string(payload)}:
			default:
			}
		},
	})
	if err != nil {
		return err
	}
	defer c.Close()
	filters := []string{birth}
	if cfg.Control {
		filters = append(filters, cfg.Node+"/site/+/+/set", cfg.Node+"/agent/stop/set")
	}
	for _, f := range filters {
		if err := c.Subscribe(f); err != nil {
			return err
		}
	}
	sent := map[string][]byte{}
	var last []byte
	publish := func(force bool) error {
		list, err := s.Sites.List()
		if err != nil {
			return nil // keep the last state
		}
		if err := s.announce(c, hassEntities(cfg, list), force, sent); err != nil {
			return err
		}
		data, _ := json.Marshal(s.hassSnapshot(list))
		if !force && bytes.Equal(data, last) {
			return nil
		}
		last = data
		return c.Publish(cfg.Node+"/state", data, true)
	}
	if err := publish(true); err != nil {
		return err
	}
	if err := c.Publish(cfg.Node+"/status", []byte("online"), true); err != nil {
		return err
	}
	s.hass.set(true, nil)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			c.Publish(cfg.Node+"/status", []byte("offline"), true)
			return nil
		case <-c.Done():
			return c.Err()
		case <-wake:
			if s.loadHass() != cfg {
				next := s.loadHass()
				if !next.Enabled || next.Prefix != cfg.Prefix || next.Node != cfg.Node {
					// Leave nothing behind under the old names.
					_ = s.announce(c, nil, false, sent)
					_ = c.Publish(cfg.Node+"/state", nil, true)
					_ = c.Publish(cfg.Node+"/status", nil, true)
				}
				return nil
			}
		case m := <-inbox:
			if m.topic == birth {
				force = m.payload == "online"
				break
			}
			s.hassCommand(ctx, cfg, m)
			last = nil // answer at once, also when nothing changed
		case <-tick.C:
		}
		if err := publish(force); err != nil {
			return err
		}
	}
}

// hassCommand carries out one switch.
func (s *Server) hassCommand(ctx context.Context, cfg hassConfig, m hassMessage) {
	if !cfg.Control || m.payload != "ON" && m.payload != "OFF" {
		return
	}
	on := m.payload == "ON"
	ctx, cancel := context.WithTimeout(history.WithActor(ctx, "home-assistant"), time.Minute)
	defer cancel()
	path := strings.Split(strings.TrimPrefix(m.topic, cfg.Node+"/"), "/")
	if len(path) == 3 && path[0] == "agent" {
		_, err := s.setAgentStopped(on)
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "agent-stop", OK: err == nil, Summary: "Agent-Not-Aus über Home Assistant: " + m.payload, Error: errText(err)})
		return
	}
	if len(path) != 4 || path[0] != "site" {
		return
	}
	id := path[1]
	site, err := s.Sites.Get(id)
	if err != nil {
		return
	}
	switch path[2] {
	case "enabled":
		if site.Enabled == on {
			return
		}
		var reloaded bool
		_, err = s.Sites.SetEnabled(ctx, id, on, s.siteCommit(&reloaded))
		s.recordSite(id, id, map[bool]string{true: "aktiviert (Home Assistant)", false: "deaktiviert (Home Assistant)"}[on], err)
	case "maintenance":
		if site.Mode != sites.ModeRedirect && (site.Maintenance != nil && site.Maintenance.Enabled) != on {
			_, _, _ = s.setMaintenance(ctx, id, maintenanceRequest{Enabled: on}) // records itself
		}
	}
}

// ---------- API ----------

func (s *Server) handleHassGet(w http.ResponseWriter, r *http.Request) {
	c := s.loadHass()
	c.PasswordSet, c.Password = c.Password != "", ""
	s.hass.mu.Lock()
	state := map[string]any{"connected": s.hass.connected, "lastError": s.hass.lastErr}
	s.hass.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"settings": c, "state": state})
}

func (s *Server) handleHassSave(w http.ResponseWriter, r *http.Request) {
	var in hassConfig
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.normalize()
	if in.Password == "" && in.PasswordSet {
		in.Password = s.loadHass().Password
	}
	in.PasswordSet = false
	if err := in.validate(); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid", errText(err))
		return
	}
	data, _ := json.MarshalIndent(in, "", "  ")
	if err := os.WriteFile(s.hassFile(), data, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "home-assistant", OK: true, Summary: fmt.Sprintf("Home Assistant: %s, Schalter %s", onOff(in.Enabled), onOff(in.Control))})
	s.hass.nudge()
	s.handleHassGet(w, r)
}
