package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"caddyevolved/internal/config"
)

// Change describes the effect of restoring a file, never its contents.
type Change struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Certs     bool   `json:"certs,omitempty"`
	ExactOnly bool   `json:"exactOnly,omitempty"`
}

type comparison struct{ changes []Change }

func (c *comparison) removed(name string, certs, exactOnly bool) {
	c.changes = append(c.changes, Change{Name: name, Kind: "removed", Certs: certs, ExactOnly: exactOnly})
}

func (c *comparison) compare(name string, data []byte, mode os.FileMode, certs bool) error {
	info, err := os.Lstat(name)
	kind := "changed"
	switch {
	case errors.Is(err, os.ErrNotExist):
		kind = "added"
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return fmt.Errorf("not a regular file: %s", name)
	case info.Size() == int64(len(data)) && info.Mode().Perm() == mode:
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		current, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
		if err != nil {
			return err
		}
		if bytes.Equal(current, data) {
			return nil
		}
	}
	c.changes = append(c.changes, Change{Name: name, Kind: kind, Certs: certs})
	return nil
}

// Preview computes the full set once so option changes need no second upload.
func Preview(paths config.Paths, data []byte, pass string) (Manifest, []string, []Change, error) {
	m, members, err := open(data, pass)
	if err != nil {
		return m, nil, nil, err
	}
	m.Encrypted = IsEncrypted(data)
	names := make([]string, 0, len(members))
	for _, mb := range members {
		names = append(names, mb.name)
	}
	c := comparison{changes: []Change{}}
	_, err = apply(paths, m, members, RestoreOptions{Exact: m.Complete, Certs: m.Certs}, false, &c)
	if err != nil {
		return m, nil, nil, err
	}
	sort.Slice(c.changes, func(i, j int) bool { return c.changes[i].Name < c.changes[j].Name })
	return m, names, c.changes, nil
}
