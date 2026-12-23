package api

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"caddyevolved/internal/accesslog"
	"caddyevolved/internal/mqtt"
)

// fakeBroker keeps retained messages and forwards publishes, enough MQTT
// for one test. CEV_MQTT points the same test at a real broker.
func fakeBroker(t *testing.T) string {
	if u := os.Getenv("CEV_MQTT"); u != "" {
		return u
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	retained := map[string][]byte{}
	subs := map[net.Conn][]string{}
	packet := func(c net.Conn, typ byte, body []byte) {
		head := []byte{typ}
		n := len(body)
		for {
			d := byte(n % 128)
			if n /= 128; n > 0 {
				d |= 0x80
			}
			head = append(head, d)
			if n == 0 {
				break
			}
		}
		c.Write(append(head, body...))
	}
	match := func(filter, topic string) bool {
		f, p := strings.Split(filter, "/"), strings.Split(topic, "/")
		for i := range f {
			if f[i] == "#" {
				return true
			}
			if i >= len(p) || f[i] != "+" && f[i] != p[i] {
				return false
			}
		}
		return len(f) == len(p)
	}
	serve := func(c net.Conn) {
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			typ, err := r.ReadByte()
			if err != nil {
				return
			}
			n, err := binary.ReadUvarint(r)
			if err != nil {
				return
			}
			body := make([]byte, n)
			io.ReadFull(r, body)
			mu.Lock()
			switch typ >> 4 {
			case 1:
				packet(c, 0x20, []byte{0, 0})
			case 8:
				f := string(body[4 : 4+binary.BigEndian.Uint16(body[2:])])
				subs[c] = append(subs[c], f)
				packet(c, 0x90, []byte{body[0], body[1], 0})
				for topic, msg := range retained {
					if match(f, topic) {
						packet(c, 0x31, append(binary.BigEndian.AppendUint16(nil, uint16(len(topic))), append([]byte(topic), msg...)...))
					}
				}
			case 3:
				k := 2 + int(binary.BigEndian.Uint16(body))
				topic, msg := string(body[2:k]), body[k:]
				if typ&1 != 0 {
					if retained[topic] = msg; len(msg) == 0 {
						delete(retained, topic)
					}
				}
				for conn, fs := range subs {
					for _, f := range fs {
						if match(f, topic) {
							packet(conn, 0x30, body)
							break
						}
					}
				}
			case 14:
				mu.Unlock()
				return
			}
			mu.Unlock()
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return "mqtt://" + l.Addr().String()
}

// Acceptance J1: devices appear by discovery alone, and the maintenance
// switch works at once.
func TestHomeAssistant(t *testing.T) {
	s, tok := presetServer(t)
	os.MkdirAll(s.Paths.StateDir, 0o755)
	broker := fakeBroker(t)
	call := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	const id = "a-example-com"
	if c, b := call("POST", "/api/sites", `{"domains":["a.example.com"],"mode":"proxy","upstreams":["127.0.0.1:1"],"tls":"auto","enabled":true}`); c != 201 {
		t.Fatal(c, b)
	}
	if c, _ := call("PUT", "/api/homeassistant", `{"enabled":true}`); c != 403 {
		t.Errorf("Token darf die Verbindung ändern: %d", c)
	}
	save := func(c hassConfig) {
		data, _ := json.Marshal(c)
		os.WriteFile(s.hassFile(), data, 0o600)
		s.hass.nudge()
	}
	save(hassConfig{Enabled: true, URL: broker, Control: true, Lang: "de", Password: ""})

	var mu sync.Mutex
	seen := map[string]string{}
	ha, err := mqtt.Dial(t.Context(), mqtt.Options{URL: broker, ClientID: "ha", OnMessage: func(topic string, p []byte, _ bool) {
		mu.Lock()
		seen[topic] = string(p)
		mu.Unlock()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ha.Close()
	ha.Subscribe("homeassistant/#")
	ha.Subscribe("caddyevolved/#")
	wait := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 100; i++ {
			mu.Lock()
			done := ok()
			mu.Unlock()
			if done {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("%s: %v", what, seen)
	}
	// A stale retained command from before must not act.
	ha.Publish("caddyevolved/site/"+id+"/enabled/set", []byte("OFF"), true)
	time.Sleep(50 * time.Millisecond)

	s.hass.rate.observe(accesslog.Entry{TS: time.Now(), Block: "waf"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.hassLoop(ctx)

	const maint = "homeassistant/switch/caddyevolved/site_" + id + "_maintenance/config"
	wait("online", func() bool { return seen["caddyevolved/status"] == "online" && seen[maint] != "" })
	mu.Lock()
	var conf map[string]any
	json.Unmarshal([]byte(seen[maint]), &conf)
	if conf["name"] != "Wartungsmodus" || conf["command_topic"] != "caddyevolved/site/"+id+"/maintenance/set" || conf["device"].(map[string]any)["name"] != "a.example.com" {
		t.Errorf("%v", conf)
	}
	if !strings.Contains(seen["caddyevolved/state"], `"requests":1,"blocked":1`) || !strings.Contains(seen["caddyevolved/state"], `"enabled":"ON"`) {
		t.Errorf("%s", seen["caddyevolved/state"])
	}
	mu.Unlock()

	start := time.Now()
	ha.Publish("caddyevolved/site/"+id+"/maintenance/set", []byte("ON"), false)
	wait("Wartungsmodus", func() bool { return strings.Contains(seen["caddyevolved/state"], `"maintenance":"ON"`) })
	if x, _ := s.Sites.Get(id); x.Maintenance == nil || !x.Maintenance.Enabled || !x.Enabled || time.Since(start) > 3*time.Second {
		t.Errorf("%+v nach %s", x, time.Since(start))
	}
	ha.Publish("caddyevolved/agent/stop/set", []byte("ON"), false)
	wait("Not-Aus", func() bool { return strings.Contains(seen["caddyevolved/state"], `"agent_stop":"ON"`) })
	if !s.loadAgentConfig().Stopped {
		t.Error("Not-Aus wirkt nicht")
	}

	// Without control the switches become plain sensors and commands do nothing.
	save(hassConfig{Enabled: true, URL: broker, Lang: "de"})
	wait("Schalter weg", func() bool {
		return seen[maint] == "" && seen["homeassistant/binary_sensor/caddyevolved/site_"+id+"_maintenance/config"] != ""
	})
	ha.Publish("caddyevolved/site/"+id+"/maintenance/set", []byte("OFF"), false)
	time.Sleep(150 * time.Millisecond)
	if x, _ := s.Sites.Get(id); !x.Maintenance.Enabled {
		t.Error("Befehl ohne Erlaubnis ausgeführt")
	}
	// Switched off, nothing stays behind.
	save(hassConfig{URL: broker})
	wait("aufgeräumt", func() bool {
		for topic, v := range seen {
			if v != "" && !strings.HasSuffix(topic, "/set") {
				return false
			}
		}
		return true
	})
	ha.Publish("caddyevolved/site/"+id+"/enabled/set", nil, true)
}

func TestHassConfig(t *testing.T) {
	for _, c := range []hassConfig{{Enabled: true}, {URL: "http://x"}, {URL: "mqtt://x/y"}, {Node: "a/b"}, {Node: "homeassistant"}, {Node: "#"}} {
		c.normalize()
		if c.validate() == nil {
			t.Errorf("angenommen: %+v", c)
		}
	}
	c := hassConfig{Enabled: true, URL: "mqtt://10.0.0.1"}
	if c.normalize(); c.validate() != nil {
		t.Error("gültige Adresse abgelehnt")
	}
}
