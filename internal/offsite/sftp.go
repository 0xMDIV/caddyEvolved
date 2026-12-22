package offsite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sftpStore logs in with the password if there is one, else with the key.
type sftpStore struct {
	t       Target
	keyFile string
}

// UnknownHostKey is returned until the server's key is confirmed.
type UnknownHostKey struct{ Key, Fingerprint string }

func (e *UnknownHostKey) Error() string {
	return "Schlüssel des SFTP-Servers noch nicht bestätigt: " + e.Fingerprint
}

func (s sftpStore) dial(ctx context.Context) (*sftp.Client, func(), error) {
	cfg := &ssh.ClientConfig{User: s.t.User, Timeout: 10 * time.Second}
	if s.t.Secret != "" {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(s.t.Secret), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range a {
				a[i] = s.t.Secret
			}
			return a, nil
		})}
	} else {
		data, err := os.ReadFile(s.keyFile)
		if err != nil {
			return nil, nil, err
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, nil, err
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	var unknown *UnknownHostKey
	cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if s.t.HostKey == "" {
			unknown = &UnknownHostKey{line, ssh.FingerprintSHA256(key)}
			return unknown
		}
		if line != s.t.HostKey {
			return errors.New("der Schlüssel des SFTP-Servers hat sich geändert – Verbindung abgelehnt")
		}
		return nil
	}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.t.HostKey)); err == nil {
		// Ask for the confirmed key type, servers offer several.
		cfg.HostKeyAlgorithms = []string{pub.Type()}
		if pub.Type() == ssh.KeyAlgoRSA {
			cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
	}
	addr := s.t.URL
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "22")
	}
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		if unknown != nil {
			return nil, nil, unknown
		}
		return nil, nil, err
	}
	client := ssh.NewClient(conn, chans, reqs)
	c, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, nil, fmt.Errorf("SFTP: %w", err)
	}
	return c, func() { c.Close(); client.Close() }, nil
}

func (s sftpStore) file(name string) string { return path.Join(s.t.Path, name) }

func (s sftpStore) Put(ctx context.Context, c Copy) error {
	cl, done, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer done()
	if s.t.Path != "" {
		if err := cl.MkdirAll(s.t.Path); err != nil {
			return fmt.Errorf("Ordner %s: %w", s.t.Path, err)
		}
	}
	tmp := s.file(c.Name + ".tmp")
	f, err := cl.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = f.Write(c.Data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = cl.Chmod(tmp, 0o600)
		err = cl.Rename(tmp, s.file(c.Name))
	}
	if err != nil {
		_ = cl.Remove(tmp)
	}
	return err
}

func (s sftpStore) List(ctx context.Context) ([]Entry, error) {
	cl, done, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	dir := s.t.Path
	if dir == "" {
		dir = "."
	}
	files, err := cl.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []Entry
	for _, f := range files {
		if f.Mode().IsRegular() && ValidName(f.Name()) {
			out = append(out, Entry{f.Name(), f.Size(), timeOf(f.Name())})
		}
	}
	return newestFirst(out), err
}

func (s sftpStore) Get(ctx context.Context, name string) ([]byte, error) {
	cl, done, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	f, err := cl.Open(s.file(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f)
}

func (s sftpStore) Delete(ctx context.Context, name string) error {
	cl, done, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer done()
	return cl.Remove(s.file(name))
}

// PublicKey returns the authorized_keys line of the key in file, which is
// made on first use.
func PublicKey(file string) (string, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return "", gerr
		}
		block, gerr := ssh.MarshalPrivateKey(priv, "caddyevolved-backup")
		if gerr != nil {
			return "", gerr
		}
		data = pem.EncodeToMemory(block)
		err = os.WriteFile(file, data, 0o600)
	}
	if err != nil {
		return "", err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return "", err
	}
	return "restrict " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " caddyevolved-backup", nil
}
