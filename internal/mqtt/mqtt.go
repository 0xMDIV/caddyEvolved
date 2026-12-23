// Package mqtt is a small MQTT 3.1.1 client: connect with a last will,
// publish and subscribe with QoS 0, keep-alive. That is all Home Assistant
// discovery needs; the caller reconnects when Done is closed.
package mqtt

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"time"
)

const (
	keepAlive = 30 * time.Second
	// maxPacket bounds what a broker may send; commands are tiny.
	maxPacket = 64 << 10
)

// Options describe a connection.
type Options struct {
	URL      string // mqtt://host[:1883] or mqtts://host[:8883]
	User     string
	Password string
	ClientID string
	CA       string // PEM, for mqtts with an own CA
	// Will is published (retained) by the broker when the connection drops.
	WillTopic, WillPayload string
	// OnMessage runs for every received message, one at a time.
	OnMessage func(topic string, payload []byte, retained bool)
}

// ParseURL returns the address and whether TLS is used.
func ParseURL(raw string) (addr string, secure bool, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		return "", false, errors.New("Adresse wie mqtt://192.168.1.10:1883")
	}
	port := u.Port()
	switch u.Scheme {
	case "mqtt", "tcp":
		if port == "" {
			port = "1883"
		}
	case "mqtts", "ssl":
		secure = true
		if port == "" {
			port = "8883"
		}
	default:
		return "", false, errors.New("Adresse beginnt mit mqtt:// oder mqtts://")
	}
	return net.JoinHostPort(u.Hostname(), port), secure, nil
}

// Conn is a live connection.
type Conn struct {
	c    net.Conn
	mu   sync.Mutex // writes
	done chan struct{}
	once sync.Once
	err  error
	id   uint16
}

// Dial connects and waits for the broker's answer.
func Dial(ctx context.Context, o Options) (*Conn, error) {
	addr, secure, err := ParseURL(o.URL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if secure {
		host, _, _ := net.SplitHostPort(addr)
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if o.CA != "" {
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM([]byte(o.CA)) {
				raw.Close()
				return nil, errors.New("CA: kein PEM-Zertifikat")
			}
		}
		t := tls.Client(raw, cfg)
		if err := t.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		raw = t
	}
	c := &Conn{c: raw, done: make(chan struct{})}
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(raw)
	if err := c.write(0x10, connectBody(o)); err != nil {
		raw.Close()
		return nil, err
	}
	typ, body, err := readPacket(r)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if typ>>4 != 2 || len(body) != 2 {
		raw.Close()
		return nil, errors.New("keine MQTT-Antwort")
	}
	if body[1] != 0 {
		raw.Close()
		return nil, fmt.Errorf("Broker lehnt ab: %s", refusal(body[1]))
	}
	raw.SetDeadline(time.Time{})
	go c.read(r, o.OnMessage)
	go c.ping()
	return c, nil
}

func refusal(code byte) string {
	switch code {
	case 4, 5:
		return "Benutzer oder Passwort falsch oder ohne Berechtigung"
	case 2:
		return "Client-Kennung nicht erlaubt"
	case 3:
		return "Dienst nicht verfügbar"
	}
	return fmt.Sprintf("Code %d", code)
}

func str(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

func connectBody(o Options) []byte {
	flags := byte(0x02) // clean session
	if o.WillTopic != "" {
		flags |= 0x04 | 0x20 // will, retained
	}
	if o.User != "" {
		flags |= 0x80
		if o.Password != "" {
			flags |= 0x40
		}
	}
	b := str(nil, "MQTT")
	b = append(b, 4, flags)
	b = binary.BigEndian.AppendUint16(b, uint16(keepAlive/time.Second))
	b = str(b, o.ClientID)
	if o.WillTopic != "" {
		b = str(str(b, o.WillTopic), o.WillPayload)
	}
	if o.User != "" {
		b = str(b, o.User)
		if o.Password != "" {
			b = str(b, o.Password)
		}
	}
	return b
}

func (c *Conn) write(typ byte, body []byte) error {
	head := []byte{typ}
	n := len(body)
	for {
		d := byte(n % 128)
		if n /= 128; n > 0 {
			head = append(head, d|0x80)
			continue
		}
		head = append(head, d)
		break
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.c.Write(append(head, body...))
	return err
}

func readPacket(r *bufio.Reader) (byte, []byte, error) {
	typ, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	n, shift := 0, 0
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		n |= int(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		if shift += 7; shift > 21 {
			return 0, nil, errors.New("MQTT: ungültige Länge")
		}
	}
	if n > maxPacket {
		return 0, nil, errors.New("MQTT: Nachricht zu groß")
	}
	body := make([]byte, n)
	_, err = io.ReadFull(r, body)
	return typ, body, err
}

func (c *Conn) read(r *bufio.Reader, onMessage func(string, []byte, bool)) {
	for {
		c.c.SetReadDeadline(time.Now().Add(2 * keepAlive))
		typ, body, err := readPacket(r)
		if err != nil {
			c.close(err)
			return
		}
		if typ>>4 != 3 || len(body) < 2 {
			continue // acknowledgements and ping answers
		}
		n := int(binary.BigEndian.Uint16(body))
		rest := 2 + n
		if typ&0x06 != 0 {
			rest += 2 // packet id; never asked for, but harmless
		}
		if len(body) < rest {
			c.close(errors.New("MQTT: beschädigte Nachricht"))
			return
		}
		if onMessage != nil {
			onMessage(string(body[2:2+n]), body[rest:], typ&1 != 0)
		}
	}
}

func (c *Conn) ping() {
	t := time.NewTicker(keepAlive * 2 / 3)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			if err := c.write(0xC0, nil); err != nil {
				c.close(err)
				return
			}
		}
	}
}

// Publish sends a message; an empty retained one deletes the topic.
func (c *Conn) Publish(topic string, payload []byte, retain bool) error {
	typ := byte(0x30)
	if retain {
		typ |= 1
	}
	return c.write(typ, append(str(nil, topic), payload...))
}

// Subscribe asks for topics matching the filter.
func (c *Conn) Subscribe(filter string) error {
	c.mu.Lock()
	c.id++
	id := c.id
	c.mu.Unlock()
	return c.write(0x82, append(str(binary.BigEndian.AppendUint16(nil, id), filter), 0))
}

func (c *Conn) close(err error) {
	c.once.Do(func() {
		c.err = err
		c.c.Close()
		close(c.done)
	})
}

// Close says goodbye; the broker then does not publish the will.
func (c *Conn) Close() {
	c.write(0xE0, nil)
	c.close(net.ErrClosed)
}

// Done is closed when the connection ends; Err then says why.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err is the reason after Done.
func (c *Conn) Err() error {
	<-c.done
	return c.err
}
