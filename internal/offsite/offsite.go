// Package offsite copies backups to other places (I7): S3 compatible
// storage, SFTP, a mounted folder and a git repository. Whatever leaves the
// host is sealed; the git repository also gets the caddy files in plain,
// without anything that looks like a credential.
package offsite

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kinds of targets.
const (
	S3     = "s3"
	SFTP   = "sftp"
	Folder = "folder"
	Git    = "git"
)

const maxFile = 256 << 20

// Target is one place for copies.
type Target struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Keep is how many copies of this instance stay; git keeps its history.
	Keep int `json:"keep"`
	// URL is the S3 endpoint, the git repository or host[:port] for SFTP.
	URL string `json:"url,omitempty"`
	// Path is the folder there, for S3 the prefix.
	Path   string `json:"path,omitempty"`
	Bucket string `json:"bucket,omitempty"`
	Region string `json:"region,omitempty"`
	Branch string `json:"branch,omitempty"`
	// User is the S3 access key or the user name, Secret what belongs to it.
	User   string `json:"user,omitempty"`
	Secret string `json:"secret,omitempty"`
	// HostKey is the confirmed key of the SFTP server.
	HostKey string `json:"hostKey,omitempty"`
}

// Entry is one stored copy.
type Entry struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	At   time.Time `json:"at"`
}

// Copy is what goes to a target. Plain are readable files for git.
type Copy struct {
	Name    string
	Data    []byte
	Plain   map[string][]byte
	Message string
}

// Store is an opened target.
type Store interface {
	Put(ctx context.Context, c Copy) error
	List(ctx context.Context) ([]Entry, error)
	Get(ctx context.Context, name string) ([]byte, error)
	Delete(ctx context.Context, name string) error
}

// Env is what the targets need from this host.
type Env struct {
	KeyFile string // private SSH key for SFTP
	WorkDir string // for the clone of a git repository
}

var (
	reID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reBucket = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$`)
	reBranch = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)
	reHost   = regexp.MustCompile(`^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$`)
	reName   = regexp.MustCompile(`^offsite-[a-z0-9-]+-[0-9]{8}-[0-9]{6}\.cevbak$`)
)

// Normalize trims and fills in defaults.
func (t *Target) Normalize() {
	for _, p := range []*string{&t.ID, &t.URL, &t.Path, &t.Bucket, &t.Region, &t.Branch, &t.User, &t.HostKey} {
		*p = strings.TrimSpace(*p)
	}
	if t.Keep == 0 {
		t.Keep = 14
	}
	t.URL = strings.TrimRight(t.URL, "/")
	switch t.Kind {
	case S3:
		t.Path = strings.Trim(t.Path, "/")
		if t.Region == "" {
			t.Region = "us-east-1"
		}
	case Git:
		if t.Branch == "" {
			t.Branch = "main"
		}
	}
}

// Validate names the first problem.
func (t Target) Validate() error {
	if !reID.MatchString(t.ID) {
		return errors.New("Name des Ziels: nur a-z, 0-9 und Bindestrich")
	}
	if t.Keep < 1 || t.Keep > 1000 {
		return errors.New("Aufbewahren: 1 bis 1000")
	}
	if strings.ContainsAny(t.Path+t.User+t.Secret, "\r\n\x00") || slices.Contains(strings.Split(t.Path, "/"), "..") {
		return errors.New("Ordner oder Zugangsdaten enthalten ungültige Zeichen")
	}
	switch t.Kind {
	case S3, Git:
		u, err := url.Parse(t.URL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("Adresse wie https://s3.example.com angeben, Zugangsdaten in die eigenen Felder")
		}
		if t.Kind == Git {
			if !reBranch.MatchString(t.Branch) || strings.Contains(t.Branch, "..") {
				return errors.New("Branch ungültig")
			}
			return nil
		}
		if strings.Trim(u.Path, "/") != "" {
			return errors.New("S3-Adresse ohne Pfad angeben, der Bucket hat ein eigenes Feld")
		}
		if !reBucket.MatchString(t.Bucket) {
			return errors.New("Bucket ungültig")
		}
		if t.User == "" || t.Secret == "" {
			return errors.New("S3 braucht Access Key und Secret Key")
		}
	case SFTP:
		if !reHost.MatchString(t.URL) || t.User == "" {
			return errors.New("SFTP braucht Server (host oder host:port) und Benutzer")
		}
	case Folder:
		if !path.IsAbs(filepath.ToSlash(t.Path)) || path.Clean(filepath.ToSlash(t.Path)) == "/" {
			return errors.New("Ordner als absoluten Pfad angeben, z. B. /mnt/nas/caddy")
		}
	default:
		return errors.New("Ziel: s3, sftp, folder oder git")
	}
	return nil
}

// Open returns the store of a valid target.
func Open(t Target, env Env) (Store, error) {
	switch t.Kind {
	case S3:
		return s3Store{t}, nil
	case SFTP:
		return sftpStore{t, env.KeyFile}, nil
	case Folder:
		return folderStore{t.Path}, nil
	case Git:
		return gitStore{t, filepath.Join(env.WorkDir, t.ID)}, nil
	}
	return nil, errors.New("unbekanntes Ziel")
}

// FileName names a copy of the instance.
func FileName(instance string, at time.Time) string {
	return "offsite-" + instance + "-" + at.UTC().Format("20060102-150405") + ".cevbak"
}

// ValidName accepts only names FileName makes.
func ValidName(name string) bool { return reName.MatchString(name) }

// timeOf reads the time in a file name.
func timeOf(name string) time.Time {
	s := strings.TrimSuffix(name, ".cevbak")
	if len(s) < 15 {
		return time.Time{}
	}
	at, _ := time.Parse("20060102-150405", s[len(s)-15:])
	return at
}

func newestFirst(list []Entry) []Entry {
	slices.SortFunc(list, func(a, b Entry) int { return b.At.Compare(a.At) })
	return list
}

// Prune deletes the oldest copies of instance beyond keep. Files of other
// instances and anything else in the folder stay.
func Prune(ctx context.Context, s Store, instance string, keep int) error {
	if _, ok := s.(gitStore); ok {
		return nil
	}
	list, err := s.List(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range newestFirst(list) {
		if e.Name != FileName(instance, e.At) {
			continue
		}
		if n++; n > max(keep, 1) {
			if err := s.Delete(ctx, e.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// Check writes, reads and deletes a small file, or for git reads the
// repository.
func Check(ctx context.Context, s Store) error {
	if g, ok := s.(gitStore); ok {
		return g.check(ctx)
	}
	if f, ok := s.(folderStore); ok {
		if err := f.mark(); err != nil {
			return err
		}
	}
	name := FileName("test", time.Now())
	if err := s.Put(ctx, Copy{Name: name, Data: []byte("test")}); err != nil {
		return err
	}
	data, err := s.Get(ctx, name)
	if err == nil && string(data) != "test" {
		err = errors.New("Testdatei kam verändert zurück")
	}
	if derr := s.Delete(ctx, name); err == nil && derr != nil {
		err = fmt.Errorf("Testdatei löschen: %w", derr)
	}
	return err
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errors.New("Datei zu groß (max. 256 MB)")
	}
	return data, err
}

// folderStore is a directory, usually a mounted network share.
type folderStore struct{ dir string }

// The marker tells a mounted share from the empty mount point below it.
const marker = ".caddyevolved-backup"

func (f folderStore) mark() error {
	if st, err := os.Stat(f.dir); err != nil || !st.IsDir() {
		return fmt.Errorf("Ordner %s gibt es nicht (in Docker als Volume einbinden)", f.dir)
	}
	return os.WriteFile(filepath.Join(f.dir, marker), []byte("caddyEvolved\n"), 0o600)
}

func (f folderStore) mounted() error {
	if _, err := os.Stat(filepath.Join(f.dir, marker)); err != nil {
		return fmt.Errorf("%s ist nicht eingehängt (Datei %s fehlt)", f.dir, marker)
	}
	return nil
}

func (f folderStore) Put(_ context.Context, c Copy) error {
	if err := f.mounted(); err != nil {
		return err
	}
	tmp := filepath.Join(f.dir, "."+c.Name+".tmp")
	if err := os.WriteFile(tmp, c.Data, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(f.dir, c.Name))
}

func (f folderStore) List(context.Context) ([]Entry, error) {
	if err := f.mounted(); err != nil {
		return nil, err
	}
	files, err := os.ReadDir(f.dir)
	var out []Entry
	for _, e := range files {
		if info, ierr := e.Info(); ierr == nil && info.Mode().IsRegular() && ValidName(e.Name()) {
			out = append(out, Entry{e.Name(), info.Size(), timeOf(e.Name())})
		}
	}
	return newestFirst(out), err
}

func (f folderStore) Get(_ context.Context, name string) ([]byte, error) {
	file, err := os.Open(filepath.Join(f.dir, name))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readLimited(file)
}

func (f folderStore) Delete(_ context.Context, name string) error {
	return os.Remove(filepath.Join(f.dir, name))
}
