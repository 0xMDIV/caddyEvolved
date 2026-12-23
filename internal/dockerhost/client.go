package dockerhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Labels a container can carry as suggestions; nothing is published by them.
const (
	LabelDomain  = "caddyevolved.domain"
	LabelProfile = "caddyevolved.profile"
	LabelPort    = "caddyevolved.port"
)

// Port is a way caddy can reach a container.
type Port struct {
	Upstream string `json:"upstream"` // host:port for caddy
	Private  int    `json:"private"`  // port inside the container
	// LocalOnly: published on the Docker host's loopback only.
	LocalOnly bool `json:"localOnly,omitempty"`
	// Guessed: host network, the port comes from the image.
	Guessed bool `json:"guessed,omitempty"`
}

// Container is a running container with something to proxy.
type Container struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	Ports   []Port   `json:"ports"`
	Domains []string `json:"domains,omitempty"`
	Profile string   `json:"profile,omitempty"`
	Port    int      `json:"port,omitempty"` // preferred private port by label
}

// UnknownHostKey is returned until the SSH server's key is confirmed.
type UnknownHostKey struct{ Key, Fingerprint string }

func (e *UnknownHostKey) Error() string {
	return "SSH-Schlüssel des Servers noch nicht bestätigt: " + e.Fingerprint
}

const maxBody = 8 << 20

// apiContainer is the part of GET /containers/json used here.
type apiContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
}

// List returns the running containers. keyFile holds caddyEvolved's SSH key;
// ports returns the ports an image is known to use.
func List(ctx context.Context, h Host, keyFile string, ports func(image string) []int) ([]Container, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, base, closer, err := h.client(ctx, keyFile)
	if err != nil {
		return nil, err
	}
	defer closer()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/containers/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		var unknown *UnknownHostKey
		if errors.As(err, &unknown) {
			return nil, unknown
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Docker antwortet mit HTTP %d", resp.StatusCode)
	}
	var raw []apiContainer
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("keine Docker-Antwort: %w", err)
	}
	return convert(raw, h.reachAt(), ports), nil
}

func convert(raw []apiContainer, reach string, known func(string) []int) []Container {
	out := []Container{}
	for _, c := range raw {
		x := Container{ID: c.ID[:min(12, len(c.ID))], Image: c.Image, Ports: []Port{}, Profile: c.Labels[LabelProfile]}
		if len(c.Names) > 0 {
			x.Name = strings.TrimPrefix(c.Names[0], "/")
		}
		x.Port, _ = strconv.Atoi(c.Labels[LabelPort])
		for _, d := range strings.FieldsFunc(c.Labels[LabelDomain], func(r rune) bool { return r == ',' || r == ' ' }) {
			x.Domains = append(x.Domains, strings.ToLower(d))
		}
		for _, p := range c.Ports {
			if p.PublicPort == 0 || p.Type != "tcp" {
				continue
			}
			host, local := reach, false
			if ip := net.ParseIP(p.IP); ip != nil && ip.IsLoopback() {
				local = !isLoopback(reach)
			} else if ip != nil && !ip.IsUnspecified() {
				host = p.IP // bound to one address
			}
			port := Port{Upstream: net.JoinHostPort(host, strconv.Itoa(p.PublicPort)), Private: p.PrivatePort, LocalOnly: local}
			if !slices.Contains(x.Ports, port) { // IPv4 and IPv6 entries
				x.Ports = append(x.Ports, port)
			}
		}
		if c.HostConfig.NetworkMode == "host" {
			for _, p := range known(c.Image) {
				x.Ports = append(x.Ports, Port{Upstream: net.JoinHostPort(reach, strconv.Itoa(p)), Private: p, Guessed: true})
			}
		}
		if len(x.Ports) > 0 {
			sort.SliceStable(x.Ports, func(i, j int) bool { return x.Ports[i].Private < x.Ports[j].Private })
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// client returns an HTTP client for the Docker API and the base URL.
func (h Host) client(ctx context.Context, keyFile string) (*http.Client, string, func(), error) {
	none := func() {}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch h.Via {
	case ViaTCP:
		t := &http.Transport{DisableKeepAlives: true}
		if strings.HasPrefix(h.URL, "https://") {
			c, err := h.tlsConfig()
			if err != nil {
				return nil, "", none, err
			}
			t.TLSClientConfig = c
		}
		return &http.Client{Transport: t, CheckRedirect: noRedirect}, h.URL, none, nil
	case ViaSSH:
		conn, err := h.dialSSH(ctx, keyFile)
		if err != nil {
			return nil, "", none, err
		}
		t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := conn.DialContext(ctx, "unix", h.Socket)
			if err != nil {
				return nil, fmt.Errorf("Docker-Socket über SSH: %w (gehört der Benutzer zur Gruppe docker?)", err)
			}
			return c, nil
		}}
		return &http.Client{Transport: t, CheckRedirect: noRedirect}, "http://docker", func() { conn.Close() }, nil
	}
	t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", h.Socket)
	}}
	return &http.Client{Transport: t, CheckRedirect: noRedirect}, "http://docker", none, nil
}

func (h Host) dialSSH(ctx context.Context, keyFile string) (*ssh.Client, error) {
	user, addr, err := h.sshTarget()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	var unknown *UnknownHostKey
	cfg := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			if h.HostKey == "" {
				unknown = &UnknownHostKey{Key: line, Fingerprint: ssh.FingerprintSHA256(key)}
				return unknown
			}
			if line != h.HostKey {
				return errors.New("der SSH-Schlüssel des Servers hat sich geändert – Verbindung abgelehnt")
			}
			return nil
		}}
	if h.HostKey != "" {
		// Ask for the confirmed key type, servers offer several.
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.HostKey)); err == nil {
			cfg.HostKeyAlgorithms = []string{pub.Type()}
			if pub.Type() == ssh.KeyAlgoRSA {
				cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
			}
		}
	}
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		if unknown != nil {
			return nil, unknown
		}
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

// PublicKey returns caddyEvolved's own SSH key as authorized_keys line,
// creating it on first use. "restrict,port-forwarding" allows nothing but
// the tunnel to the Docker socket.
func PublicKey(keyFile string) (string, error) {
	data, err := os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return "", gerr
		}
		block, gerr := ssh.MarshalPrivateKey(priv, "caddyevolved")
		if gerr != nil {
			return "", gerr
		}
		data = pem.EncodeToMemory(block)
		if err := os.WriteFile(keyFile, data, 0o600); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return "", err
	}
	return "restrict,port-forwarding " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " caddyevolved", nil
}
