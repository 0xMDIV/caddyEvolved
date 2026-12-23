package offsite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// The example "GET Bucket (List Objects)" of the AWS documentation.
func TestS3Signature(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signS3(req, nil, "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", at)
	if a := req.Header.Get("Authorization"); !strings.HasSuffix(a, "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7") {
		t.Error(a)
	}
}

// roundTrip runs a target through storing, listing, reading and pruning.
func roundTrip(t *testing.T, s Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := Check(ctx, s); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	names := []string{FileName("pve", now), FileName("pve", now.Add(time.Hour)), FileName("pve", now.Add(2*time.Hour)), FileName("pve-2", now), FileName("nas", now)}
	for _, n := range names {
		if err := s.Put(ctx, Copy{Name: n, Data: []byte("inhalt " + n)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := Prune(ctx, s, "pve", 2); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 4 || list[0].Name != names[2] || !list[0].At.Equal(now.Add(2*time.Hour)) || list[0].Size != int64(len("inhalt "+names[2])) {
		t.Fatalf("%v %+v", err, list)
	}
	for _, e := range list {
		if e.Name == names[0] {
			t.Error("älteste Kopie noch da")
		}
	}
	if b, err := s.Get(ctx, names[1]); err != nil || string(b) != "inhalt "+names[1] {
		t.Errorf("%v %s", err, b)
	}
}

func TestFolder(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "urlaub.jpg"), []byte("x"), 0o600)
	roundTrip(t, folderStore{dir})
	if _, err := os.Stat(filepath.Join(dir, "urlaub.jpg")); err != nil {
		t.Error("fremde Datei weg")
	}
	// The share is gone: only the empty mount point is left.
	os.Remove(filepath.Join(dir, marker))
	if err := (folderStore{dir}).Put(t.Context(), Copy{Name: FileName("a", time.Now())}); err == nil {
		t.Error("in nicht eingehängten Ordner geschrieben")
	}
}

func TestSFTP(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(priv)
	keyFile := filepath.Join(dir, "key")
	line, err := PublicKey(keyFile)
	if err != nil || !strings.HasPrefix(line, "restrict ssh-ed25519 ") {
		t.Fatal(err, line)
	}
	allowed, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if string(p) == "geheim" {
				return nil, nil
			}
			return nil, errors.New("nein")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(allowed.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("nein")
		}}
	cfg.AddHostKey(hostKey)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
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
					ch, creqs, _ := nc.Accept()
					go func() {
						for r := range creqs {
							r.Reply(r.Type == "subsystem", nil)
						}
					}()
					srv, _ := sftp.NewServer(ch)
					go func() { srv.Serve(); ch.Close() }()
				}
			}()
		}
	}()
	target := Target{Kind: SFTP, URL: l.Addr().String(), User: "u", Path: dir + "/a/b"}
	var unknown *UnknownHostKey
	if err := Check(t.Context(), sftpStore{target, keyFile}); !errors.As(err, &unknown) {
		t.Fatalf("unbekannter Schlüssel: %v", err)
	}
	target.HostKey = unknown.Key
	roundTrip(t, sftpStore{target, keyFile})
	target.Path, target.Secret = dir+"/c", "geheim"
	roundTrip(t, sftpStore{target, keyFile})
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	o, _ := ssh.NewSignerFromKey(other)
	target.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(o.PublicKey())))
	if err := Check(t.Context(), sftpStore{target, keyFile}); err == nil {
		t.Error("geänderter Schlüssel angenommen")
	}
}

func TestGit(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "r.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", repo).CombinedOutput(); err != nil {
		t.Skip(string(out))
	}
	exec.Command("git", "-C", repo, "config", "http.receivepack", "true").Run()
	h := &cgi.Handler{Path: "/usr/lib/git-core/git-http-backend", Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "ich" || p != "token123" {
			w.WriteHeader(401)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	target := Target{ID: "g", Kind: Git, URL: srv.URL + "/r.git", Branch: "main", User: "ich", Secret: "token123", Keep: 1}
	if err := target.Validate(); err != nil {
		t.Fatal(err)
	}
	s, _ := Open(target, Env{WorkDir: filepath.Join(root, "work")})
	ctx := t.Context()
	if err := Check(ctx, s); err != nil {
		t.Fatal(err)
	}
	put := func(data string, plain map[string][]byte) {
		t.Helper()
		if err := s.Put(ctx, Copy{Data: []byte(data), Message: "Stand " + data, Plain: plain}); err != nil {
			t.Fatal(err)
		}
	}
	put("eins", map[string][]byte{"Caddyfile": []byte("import sites/*\n"), "sites/a.caddy": []byte("a {\n\theader_up Authorization \"Basic abc\"\n}\n")})
	// A second clone, as after a new installation, goes on from there.
	s, _ = Open(target, Env{WorkDir: filepath.Join(root, "work2")})
	put("zwei", map[string][]byte{"Caddyfile": []byte("import sites/*\n")})
	list, err := s.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %+v", err, list)
	}
	for _, e := range list {
		if !ValidCopy(e.Name) {
			t.Error(e.Name)
		}
	}
	got := map[string]bool{}
	for _, e := range list {
		b, err := s.Get(ctx, e.Name)
		if err != nil {
			t.Fatal(err)
		}
		got[string(b)] = true
	}
	if !got["eins"] || !got["zwei"] {
		t.Error(got)
	}
	files, _ := exec.Command("git", "-C", repo, "ls-tree", "-r", "--name-only", "main").Output()
	if string(files) != "caddy/Caddyfile\nconfig.cevbak\n" {
		t.Errorf("%s", files)
	}
	first, _ := exec.Command("git", "-C", repo, "show", "main~1:caddy/sites/a.caddy").Output()
	if !strings.Contains(string(first), "Authorization "+removed) || strings.Contains(string(first), "abc") {
		t.Errorf("%s", first)
	}
	target.Secret = "falsch"
	s, _ = Open(target, Env{WorkDir: filepath.Join(root, "work3")})
	if err := Check(ctx, s); err == nil || strings.Contains(err.Error(), "falsch") {
		t.Errorf("falscher Token: %v", err)
	}
}

func TestRedact(t *testing.T) {
	in := `a.example.com {
	basic_auth {
		nils $2a$14$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234
	}
	header_up X-Api-Key "kurz"
	header_up -Cookie
	reverse_proxy http://user:pw@10.0.0.1:80 {
	dns cloudflare 9aF3kLmN0pQ7rStU2vWxYz5bC8dE1gH4jK6
	uri /token/*
	api_token abc {
}
`
	out := string(Redact([]byte(in)))
	for _, s := range []string{"$2a$", `"kurz"`, "user:pw", "9aF3kL", "token abc"} {
		if strings.Contains(out, s) {
			t.Errorf("%q steht noch da:\n%s", s, out)
		}
	}
	for _, s := range []string{"a.example.com {", "nils " + removed, "reverse_proxy http://" + removed + "@10.0.0.1:80 {", "api_token " + removed + " {", "header_up -Cookie"} {
		if !strings.Contains(out, s) {
			t.Errorf("%q fehlt:\n%s", s, out)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, x := range []Target{
		{ID: "a", Kind: S3, URL: "ftp://x", Bucket: "bbb", User: "u", Secret: "s"},
		{ID: "a", Kind: S3, URL: "https://x/bucket", Bucket: "bbb", User: "u", Secret: "s"},
		{ID: "a", Kind: Git, URL: "https://user:pw@x/r.git"},
		{ID: "a", Kind: Git, URL: "--upload-pack=x"},
		{ID: "a", Kind: Git, URL: "https://x/r", Branch: "-x"},
		{ID: "a", Kind: Folder, Path: "nas"},
		{ID: "a", Kind: Folder, Path: "/mnt/../etc"},
		{ID: "a", Kind: SFTP, URL: "h"},
		{ID: "../a", Kind: Folder, Path: "/mnt"},
	} {
		x.Normalize()
		if x.Validate() == nil {
			t.Errorf("angenommen: %+v", x)
		}
	}
}
