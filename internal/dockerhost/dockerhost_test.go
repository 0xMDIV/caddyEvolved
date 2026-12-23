package dockerhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const sample = `[
 {"Id":"0123456789abcdef","Names":["/vault"],"Image":"vaultwarden/server:latest","Labels":{"caddyevolved.domain":"Vault.example.com, v.example.com","caddyevolved.port":"80"},
  "Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8090,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8090,"Type":"tcp"},{"PrivatePort":3012,"Type":"tcp"},{"IP":"0.0.0.0","PrivatePort":53,"PublicPort":53,"Type":"udp"}],"HostConfig":{"NetworkMode":"bridge"}},
 {"Id":"1","Names":["/db"],"Image":"postgres","Ports":[{"PrivatePort":5432,"Type":"tcp"}],"HostConfig":{"NetworkMode":"bridge"}},
 {"Id":"2","Names":["/ha"],"Image":"ha","Ports":[],"HostConfig":{"NetworkMode":"host"}},
 {"Id":"3","Names":["/local"],"Image":"x","Ports":[{"IP":"127.0.0.1","PrivatePort":80,"PublicPort":81,"Type":"tcp"}],"HostConfig":{"NetworkMode":"bridge"}}]`

func api(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/containers/json" {
			t.Errorf("unerwartete Anfrage: %s %s", r.Method, r.URL)
		}
		io.WriteString(w, sample)
	})
}

func known(image string) []int {
	if image == "ha" {
		return []int{8123}
	}
	return nil
}

func TestListTCP(t *testing.T) {
	srv := httptest.NewServer(api(t))
	defer srv.Close()
	h := Host{ID: "a", Via: ViaTCP, URL: strings.Replace(srv.URL, "http://", "tcp://", 1), Address: "192.168.10.132"}
	h.Normalize()
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := List(t.Context(), h, "", known)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	ha, local, vault := got[0], got[1], got[2]
	if ha.Ports[0].Upstream != "192.168.10.132:8123" || !ha.Ports[0].Guessed || !local.Ports[0].LocalOnly {
		t.Errorf("%+v %+v", ha, local)
	}
	if len(vault.Ports) != 1 || vault.Ports[0].Upstream != "192.168.10.132:8090" || strings.Join(vault.Domains, " ") != "vault.example.com v.example.com" || vault.Port != 80 || vault.ID != "0123456789ab" {
		t.Errorf("%+v", vault)
	}
}

func TestListSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: api(t)}
	go srv.Serve(l)
	defer srv.Close()
	got, err := List(t.Context(), Host{Via: ViaSocket, Socket: sock}, "", known)
	if err != nil || len(got) != 3 || got[2].Ports[0].Upstream != "127.0.0.1:8090" {
		t.Fatalf("%v %+v", err, got)
	}
}

// sshServer accepts the given key and tunnels only to the Docker socket.
func sshServer(t *testing.T, allowed string, backend string) string {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if strings.Contains(allowed, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))) {
			return nil, nil
		}
		return nil, errors.New("nein")
	}}
	cfg.AddHostKey(signer)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					data := nc.ExtraData()
					n := binary.BigEndian.Uint32(data)
					if nc.ChannelType() != "direct-streamlocal@openssh.com" || string(data[4:4+n]) != DefaultSocket {
						nc.Reject(ssh.Prohibited, "")
						continue
					}
					ch, r, _ := nc.Accept()
					go ssh.DiscardRequests(r)
					up, _ := net.Dial("tcp", backend)
					go func() { io.Copy(up, ch); up.Close() }()
					go func() { io.Copy(ch, up); ch.Close() }()
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestListSSHNeedsConfirmedKey(t *testing.T) {
	srv := httptest.NewServer(api(t))
	defer srv.Close()
	key := filepath.Join(t.TempDir(), "key")
	pub, err := PublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := PublicKey(key); again != pub || !strings.HasPrefix(pub, "restrict,port-forwarding ssh-ed25519 ") {
		t.Errorf("%q %q", pub, again)
	}
	if fi, _ := os.Stat(key); fi.Mode().Perm() != 0o600 {
		t.Errorf("Rechte %v", fi.Mode())
	}
	h := Host{ID: "s", Via: ViaSSH, SSH: "docker@" + sshServer(t, pub, strings.TrimPrefix(srv.URL, "http://"))}
	h.Normalize()
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	var unknown *UnknownHostKey
	if _, err := List(context.Background(), h, key, known); !errors.As(err, &unknown) || !strings.HasPrefix(unknown.Fingerprint, "SHA256:") {
		t.Fatalf("unbestätigter Schlüssel: %v", err)
	}
	h.HostKey = unknown.Key
	if got, err := List(context.Background(), h, key, known); err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	h.HostKey = strings.Split(strings.TrimPrefix(pub, "restrict,port-forwarding "), " caddy")[0]
	if _, err := List(context.Background(), h, key, known); err == nil || !strings.Contains(err.Error(), "geändert") {
		t.Errorf("falscher Schlüssel: %v", err)
	}
}

func TestValidate(t *testing.T) {
	for _, h := range []Host{
		{ID: "a", Via: ViaTCP, URL: "https://x:1/path"}, {ID: "a", Via: ViaTCP, URL: "ftp://x"}, {ID: "a", Via: ViaTCP, URL: "http://u:p@x"},
		{ID: "a", Via: ViaTCP, URL: "https://x:2376", Cert: "x"}, {ID: "a", Via: ViaTCP, URL: "https://x:2376", CA: "x"},
		{ID: "a", Via: ViaSSH, SSH: "-oProxyCommand=x"}, {ID: "a", Via: ViaSSH, SSH: "root@"}, {ID: "a", Via: ViaSocket, Socket: "rel"}, {ID: "../x", Via: ViaSocket}, {ID: "a", Via: "x"},
	} {
		h.Normalize()
		if h.Validate() == nil {
			t.Errorf("angenommen: %+v", h)
		}
	}
}
