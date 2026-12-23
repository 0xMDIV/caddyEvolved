package offsite

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// gitStore keeps the sealed archive and the readable caddy files in a
// repository; each copy is a commit. It uses the git program over http(s).
type gitStore struct {
	t   Target
	dir string
}

const sealedFile = "config.cevbak"

var reCommitName = regexp.MustCompile(`^git-[0-9]{8}-[0-9]{6}-([0-9a-f]{40})\.cevbak$`)

// ValidCopy accepts the names List returns for any kind of target.
func ValidCopy(name string) bool { return ValidName(name) || reCommitName.MatchString(name) }

func (g gitStore) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, errors.New("das Programm git ist auf diesem Server nicht installiert (apt install git)")
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	// The token goes through the environment: arguments are visible to all.
	conf := [][2]string{{"user.name", "caddyEvolved"}, {"user.email", "caddyevolved@localhost"}, {"commit.gpgsign", "false"}, {"core.hooksPath", "/dev/null"}, {"credential.helper", ""}, {"http.followRedirects", "false"}}
	if g.t.Secret != "" {
		user := g.t.User
		if user == "" {
			user = "git"
		}
		conf = append(conf, [2]string{"http." + g.t.URL + ".extraHeader", "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+g.t.Secret))})
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.dir, "LC_ALL=C", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ALLOW_PROTOCOL=http:https", "GIT_CONFIG_COUNT=" + strconv.Itoa(len(conf))}
	for i, c := range conf {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, c[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, c[1]))
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(msg+" "+err.Error()))
	}
	return out.Bytes(), nil
}

func (g gitStore) check(ctx context.Context) error {
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return err
	}
	_, err := g.run(ctx, g.dir, "ls-remote", "--heads", "--", g.t.URL)
	return err
}

// fetch brings the local clone to the state of the remote branch. It
// reports whether the branch exists.
func (g gitStore) fetch(ctx context.Context) (bool, error) {
	if _, err := os.Stat(filepath.Join(g.dir, ".git")); err != nil {
		if err := os.MkdirAll(g.dir, 0o700); err != nil {
			return false, err
		}
		if _, err := g.run(ctx, g.dir, "init", "-q"); err != nil {
			return false, err
		}
	}
	heads, err := g.run(ctx, g.dir, "ls-remote", "--heads", "--", g.t.URL, "refs/heads/"+g.t.Branch)
	if err != nil {
		return false, err
	}
	if len(bytes.TrimSpace(heads)) == 0 {
		return false, nil
	}
	_, err = g.run(ctx, g.dir, "fetch", "-q", "--no-tags", "--", g.t.URL, "+refs/heads/"+g.t.Branch+":refs/cev/remote")
	return true, err
}

func (g gitStore) Put(ctx context.Context, c Copy) error {
	exists, err := g.fetch(ctx)
	if err != nil {
		return err
	}
	if exists {
		if _, err := g.run(ctx, g.dir, "checkout", "-q", "-f", "--detach", "refs/cev/remote"); err != nil {
			return err
		}
	} else if _, err := g.run(ctx, g.dir, "symbolic-ref", "HEAD", "refs/heads/cev-new"); err != nil {
		return err
	}
	// Only caddy/ and the archive are ours; other files stay.
	if err := os.RemoveAll(filepath.Join(g.dir, "caddy")); err != nil {
		return err
	}
	files := map[string][]byte{sealedFile: c.Data}
	for name, data := range c.Plain {
		files["caddy/"+name] = Redact(data)
	}
	for name, data := range files {
		p := filepath.Join(g.dir, filepath.FromSlash(name))
		if !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("unsicherer Pfad %s", name)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		os.Remove(p) // never write through a link from the repository
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"add", "-A", "-f", "--", "caddy", sealedFile}, {"commit", "-q", "--allow-empty", "-m", c.Message},
		{"push", "-q", "--", g.t.URL, "HEAD:refs/heads/" + g.t.Branch}} {
		if _, err := g.run(ctx, g.dir, args...); err != nil {
			return err
		}
	}
	return nil
}

func (g gitStore) List(ctx context.Context) ([]Entry, error) {
	exists, err := g.fetch(ctx)
	if err != nil || !exists {
		return nil, err
	}
	log, err := g.run(ctx, g.dir, "log", "-n", "200", "--format=%H %ct", "refs/cev/remote", "--", sealedFile)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, l := range strings.Fields(strings.ReplaceAll(string(log), " ", ",")) {
		sha, at, _ := strings.Cut(l, ",")
		sec, _ := strconv.ParseInt(at, 10, 64)
		when := time.Unix(sec, 0).UTC()
		e := Entry{Name: "git-" + when.Format("20060102-150405") + "-" + sha + ".cevbak", At: when}
		size, err := g.run(ctx, g.dir, "cat-file", "-s", sha+":"+sealedFile)
		if err != nil {
			continue // the commit that removed it
		}
		e.Size, _ = strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64)
		out = append(out, e)
	}
	return out, nil
}

func (g gitStore) Get(ctx context.Context, name string) ([]byte, error) {
	m := reCommitName.FindStringSubmatch(name)
	if m == nil {
		return nil, errors.New("Stand gibt es nicht")
	}
	if _, err := g.fetch(ctx); err != nil {
		return nil, err
	}
	return g.run(ctx, g.dir, "cat-file", "blob", m[1]+":"+sealedFile)
}

func (g gitStore) Delete(context.Context, string) error {
	return errors.New("Stände in einem Git-Repository lassen sich nicht einzeln löschen")
}

var (
	reHashes   = regexp.MustCompile(`\$(2[abxy]|argon2id?|scrypt)\$[^\s"]+`)
	reUserinfo = regexp.MustCompile(`(://)[^\s/@"]+@`)
	reNamed    = regexp.MustCompile(`(?im)^([ \t]*(?:[^\s{}]+[ \t]+)?["+\-?>]*[^\s{}"]*(?:auth|token|secret|passw|api[-_]?key|access[-_]?key|private[-_]?key|cookie|credential|bearer)[^\s{}"]*"?[ \t]+)(\S[^\n]*?)([ \t]*\{)?[ \t]*$`)
	reLong     = regexp.MustCompile(`[A-Za-z0-9+_=-]{32,}`)
)

const removed = "(entfernt)"

// Redact takes out what looks like a credential: password hashes, values
// of settings and headers with a telling name, logins in URLs and long
// random strings. Too much is fine here, the archive has the original.
func Redact(data []byte) []byte {
	s := reHashes.ReplaceAllString(string(data), removed)
	s = reUserinfo.ReplaceAllString(s, "${1}"+removed+"@")
	s = reNamed.ReplaceAllString(s, "${1}"+removed+"${3}")
	s = reLong.ReplaceAllStringFunc(s, func(w string) string {
		if strings.ContainsAny(w, "0123456789") && strings.ContainsAny(strings.ToLower(w), "abcdefghijklmnopqrstuvwxyz") {
			return removed
		}
		return w
	})
	return []byte(s)
}
