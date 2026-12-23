package backup

import (
	"os"
	"path/filepath"
	"strings"

	"caddyevolved/internal/config"
)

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
