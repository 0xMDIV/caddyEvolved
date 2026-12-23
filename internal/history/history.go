// Package history keeps every saved version of a site or of the global
// options: when, by whom, and the full settings, one file per object.
package history

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Keep is how many versions of one object stay.
const Keep = 100

// Actions of a version.
const (
	Before  = "before" // the state found when recording began
	Created = "created"
	Changed = "changed"
	Deleted = "deleted" // Data is the last state
)

// Version is one saved state.
type Version struct {
	ID     string          `json:"id"`
	At     time.Time       `json:"at"`
	Actor  string          `json:"actor"`
	Action string          `json:"action"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// ErrNotFound: no such object or version.
var ErrNotFound = errors.New("Version nicht gefunden")

// Store writes below dir; a nil Store records nothing.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open uses dir, created on the first write.
func Open(dir string) *Store { return &Store{dir: dir} }

var keyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

func (s *Store) file(key string) (string, error) {
	if s == nil || !keyRe.MatchString(key) || strings.Contains(key, "..") {
		return "", ErrNotFound
	}
	return filepath.Join(s.dir, key+".jsonl"), nil
}

func (s *Store) read(path string) ([]Version, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Version
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var v Version
		if json.Unmarshal(sc.Bytes(), &v) == nil && v.ID != "" {
			out = append(out, v) // a torn last line is skipped
		}
	}
	return out, sc.Err()
}

func newID(now time.Time) string {
	b := make([]byte, 4)
	rand.Read(b)
	return now.Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

// Record appends a version. prev (may be nil) becomes the first entry when
// the object has no history yet, so the first change can be undone too.
func (s *Store) Record(key, actor, action string, prev, data any) error {
	if s == nil {
		return nil
	}
	path, err := s.file(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.read(path)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if len(list) == 0 && prev != nil {
		raw, err := json.Marshal(prev)
		if err != nil {
			return err
		}
		list = append(list, Version{ID: newID(now.Add(-time.Second)), At: now, Action: Before, Data: raw})
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if actor == "" {
		actor = "system"
	}
	list = append(list, Version{ID: newID(now), At: now, Actor: actor, Action: action, Data: raw})
	if len(list) > Keep {
		list = list[len(list)-Keep:]
	}
	var buf bytes.Buffer
	for _, v := range list {
		line, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(append(line, '\n'))
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// List returns the versions of key, newest first.
func (s *Store) List(key string) ([]Version, error) {
	path, err := s.file(key)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.read(path)
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, err
}

// Get returns version id of key and the one before it (nil for the first).
func (s *Store) Get(key, id string) (Version, *Version, error) {
	list, err := s.List(key)
	if err != nil {
		return Version{}, nil, err
	}
	for i, v := range list {
		if v.ID == id {
			if i+1 < len(list) {
				return v, &list[i+1], nil
			}
			return v, nil, nil
		}
	}
	return Version{}, nil, ErrNotFound
}

// Deleted lists the last version of every object below prefix whose last
// action was a delete, newest first.
func (s *Store) Deleted(prefix string) []Version {
	if s == nil {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, prefix+"*.jsonl"))
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Version
	for _, f := range files {
		if list, err := s.read(f); err == nil && len(list) > 0 && list[len(list)-1].Action == Deleted {
			out = append(out, list[len(list)-1])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

type actorKey struct{}

// WithActor names who acts in ctx.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// Actor is the name set by WithActor ("" if none).
func Actor(ctx context.Context) string {
	a, _ := ctx.Value(actorKey{}).(string)
	return a
}
