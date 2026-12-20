package caddyctl

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// reEnvRef matches {env.NAME} and {$NAME}/{$NAME:default} in a Caddyfile.
var (
	reEnvRef    = regexp.MustCompile(`\{env\.([A-Za-z_][A-Za-z0-9_]*)\}|\{\$([A-Za-z_][A-Za-z0-9_]*)\}`)
	reImportArg = regexp.MustCompile(`(?m)^\s*import\s+(\S+)`)
)

// MissingEnv lists the variables the config (and the files it imports)
// references but env and the process environment leave empty.
func MissingEnv(configPath string, env []string) []string {
	set := map[string]bool{}
	for _, kv := range append(os.Environ(), env...) {
		k, v, _ := strings.Cut(kv, "=")
		set[k] = v != ""
	}
	seen := map[string]bool{}
	var missing []string
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 4 || seen[path] {
			return
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, m := range reEnvRef.FindAllStringSubmatch(string(data), -1) {
			name := m[1] + m[2]
			if !set[name] && !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
		}
		for _, m := range reImportArg.FindAllStringSubmatch(string(data), -1) {
			target := m[1]
			if !strings.ContainsAny(target, "/\\.*") {
				continue // a snippet name, not a file
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(path), target)
			}
			files, _ := filepath.Glob(target)
			for _, f := range files {
				walk(f, depth+1)
			}
		}
	}
	walk(configPath, 0)
	slices.Sort(missing)
	return missing
}

// explain replaces a raw caddy error with a readable one when the config
// uses variables that are not set for caddyEvolved.
func (c *Client) explain(configPath string, env []string, err error) error {
	missing := MissingEnv(configPath, env)
	if len(missing) == 0 {
		return err
	}
	src := c.EnvFile
	if src == "" {
		src = "/etc/caddyevolved/env"
	}
	msgs := make([]string, len(missing))
	for i, m := range missing {
		msgs[i] = fmt.Sprintf("Variable %s ist für caddyEvolved nicht gesetzt (%s)", m, src)
	}
	return fmt.Errorf("%s: %w", strings.Join(msgs, "; "), err)
}
