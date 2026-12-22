package backup

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"caddyevolved/internal/config"
	"caddyevolved/internal/textdiff"
)

// Change is one file a restore would touch.
type Change struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // added | changed | removed
	// Diff is only there for the caddy files; the others hold credentials.
	Diff string `json:"diff,omitempty"`
}

// Changes compares an archive with the files on this host, touching nothing.
func Changes(paths config.Paths, data []byte, passphrase string) ([]Change, error) {
	_, members, err := open(data, passphrase)
	if err != nil {
		return nil, err
	}
	out := []Change{}
	kept := map[string]bool{}
	for _, mb := range members {
		base, rel := "", ""
		switch {
		case strings.HasPrefix(mb.name, prefixEtc):
			base, rel = paths.Etc, strings.TrimPrefix(mb.name, prefixEtc)
		case strings.HasPrefix(mb.name, prefixCaddyEtc):
			base, rel = paths.CaddyEtc, strings.TrimPrefix(mb.name, prefixCaddyEtc)
			if strings.HasPrefix(rel, "sites/") {
				kept[path.Base(rel)] = true
			}
		case strings.HasPrefix(mb.name, prefixCaddyData):
			base, rel = paths.CaddyStorage, strings.TrimPrefix(mb.name, prefixCaddyData)
		default:
			continue
		}
		now, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(path.Clean("/"+rel))))
		if err == nil && bytes.Equal(now, mb.data) {
			continue
		}
		c := Change{Name: mb.name, Kind: "changed"}
		if err != nil {
			c.Kind = "added"
		}
		if strings.HasPrefix(mb.name, prefixCaddyEtc) && utf8.Valid(mb.data) && len(now)+len(mb.data) < 400_000 {
			c.Diff = textdiff.Unified(rel, string(now), string(mb.data))
		}
		out = append(out, c)
	}
	files, _ := os.ReadDir(paths.SitesDir)
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".caddy") && !kept[f.Name()] {
			now, _ := os.ReadFile(filepath.Join(paths.SitesDir, f.Name()))
			out = append(out, Change{Name: prefixCaddyEtc + "sites/" + f.Name(), Kind: "removed", Diff: textdiff.Unified("sites/"+f.Name(), string(now), "")})
		}
	}
	return out, nil
}

// Plain returns the caddy files on this host by their name below /etc/caddy.
func Plain(paths config.Paths) map[string][]byte {
	out := map[string][]byte{}
	if data, err := os.ReadFile(paths.Caddyfile); err == nil {
		out["Caddyfile"] = data
	}
	files, _ := os.ReadDir(paths.SitesDir)
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".caddy") {
			if data, err := os.ReadFile(filepath.Join(paths.SitesDir, f.Name())); err == nil {
				out["sites/"+f.Name()] = data
			}
		}
	}
	return out
}
