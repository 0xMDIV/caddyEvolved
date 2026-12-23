// Package dockerhost lists the containers of a Docker host, read-only: over
// the local socket, TCP (plain for a socket proxy, or TLS with a client
// certificate) or SSH. It only ever sends GET requests – but whoever holds
// the credentials could do more, so the UI explains the risk.
package dockerhost

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Ways to reach the Docker API.
const (
	ViaSocket = "socket"
	ViaTCP    = "tcp"
	ViaSSH    = "ssh"
)

// DefaultSocket is Docker's usual place.
const DefaultSocket = "/var/run/docker.sock"

// Host is one Docker host.
type Host struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Via  string `json:"via"`
	// Socket is the socket path, local or on the SSH host.
	Socket string `json:"socket,omitempty"`
	// URL is http(s)://host:port for tcp.
	URL string `json:"url,omitempty"`
	// CA, Cert and Key are PEM for TLS; the key is never sent to the UI.
	CA   string `json:"ca,omitempty"`
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
	// SSH is user@host or user@host:port, HostKey the confirmed key of the
	// server in authorized_keys format.
	SSH     string `json:"ssh,omitempty"`
	HostKey string `json:"hostKey,omitempty"`
	// Address is where caddy reaches published ports; empty = the host's
	// own address (127.0.0.1 for the local socket).
	Address string `json:"address,omitempty"`
}

var (
	reID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	reHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$`)
	reUser = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
)

// Normalize trims input and fills defaults.
func (h *Host) Normalize() {
	for _, p := range []*string{&h.ID, &h.Name, &h.Via, &h.Socket, &h.URL, &h.SSH, &h.HostKey, &h.Address, &h.CA, &h.Cert, &h.Key} {
		*p = strings.TrimSpace(*p)
	}
	h.ID = strings.ToLower(h.ID)
	if h.Name == "" {
		h.Name = h.ID
	}
	if h.Socket == "" && h.Via != ViaTCP {
		h.Socket = DefaultSocket
	}
	if h.Via == ViaTCP {
		h.URL = strings.TrimSuffix(strings.Replace(h.URL, "tcp://", "http://", 1), "/")
	}
}

// Validate reports the first problem, worded for the UI.
func (h Host) Validate() error {
	if !reID.MatchString(h.ID) {
		return errors.New("Kennung: Kleinbuchstaben, Ziffern und Bindestriche")
	}
	if h.Address != "" && !reHost.MatchString(h.Address) {
		return errors.New("Adresse für Caddy: Name oder IP ohne Port")
	}
	switch h.Via {
	case ViaSocket:
		return checkSocket(h.Socket)
	case ViaSSH:
		if _, _, err := h.sshTarget(); err != nil {
			return err
		}
		return checkSocket(h.Socket)
	case ViaTCP:
		u, err := url.Parse(h.URL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.User != nil || u.RawQuery != "" {
			return errors.New("Adresse wie https://192.168.1.20:2376")
		}
		if u.Scheme == "https" {
			_, err := h.tlsConfig()
			return err
		}
		return nil
	}
	return fmt.Errorf("Unbekannte Verbindungsart %q", h.Via)
}

func checkSocket(p string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\n\x00") {
		return errors.New("Socket: voller Pfad wie " + DefaultSocket)
	}
	return nil
}

// sshTarget splits user@host[:port].
func (h Host) sshTarget() (user, addr string, err error) {
	user, host, ok := strings.Cut(h.SSH, "@")
	if ok && reUser.MatchString(user) {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), "22")
		}
		if name, _, err := net.SplitHostPort(host); err == nil && reHost.MatchString(name) {
			return user, host, nil
		}
	}
	return "", "", errors.New("SSH-Ziel wie docker@192.168.1.20 oder docker@192.168.1.20:22")
}

func (h Host) tlsConfig() (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if h.CA != "" {
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM([]byte(h.CA)) {
			return nil, errors.New("CA: kein PEM-Zertifikat")
		}
	}
	if (h.Cert == "") != (h.Key == "") {
		return nil, errors.New("Client-Zertifikat und Schlüssel gehören zusammen")
	}
	if h.Cert != "" {
		pair, err := tls.X509KeyPair([]byte(h.Cert), []byte(h.Key))
		if err != nil {
			return nil, errors.New("Client-Zertifikat und Schlüssel passen nicht zusammen")
		}
		c.Certificates = []tls.Certificate{pair}
	}
	return c, nil
}

// reachAt is the address caddy uses for published ports.
func (h Host) reachAt() string {
	if h.Address != "" {
		return h.Address
	}
	switch h.Via {
	case ViaTCP:
		if u, err := url.Parse(h.URL); err == nil {
			return u.Hostname()
		}
	case ViaSSH:
		if _, addr, err := h.sshTarget(); err == nil {
			host, _, _ := net.SplitHostPort(addr)
			return host
		}
	}
	return "127.0.0.1"
}

// Load reads the configured hosts; a missing file means none.
func Load(path string) ([]Host, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Host
	return out, json.Unmarshal(data, &out)
}

// Save writes the hosts, readable for root only: the file holds keys.
func Save(path string, hosts []Host) error {
	data, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
