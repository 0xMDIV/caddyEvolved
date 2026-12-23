package sites

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// GlobalFile is where the global snippet lives, next to the main Caddyfile.
func (m *Manager) GlobalFile() string {
	return filepath.Join(filepath.Dir(m.caddyfile), "caddyevolved-global.caddy")
}

// globalImportLine is what ensureGlobalImport puts into the global block.
func (m *Manager) globalImportLine() string { return "import " + filepath.ToSlash(m.GlobalFile()) }

// writeGlobal renders the snippet. It always exists – even empty – because the
// Caddyfile imports it by name and caddy refuses a missing import.
func (m *Manager) writeGlobal() error {
	return writeAtomic(m.GlobalFile(), []byte(RenderGlobal(m.opt)), 0o644)
}

// ensureGlobalImport puts the import into the Caddyfile's global options
// block, creating that block when the file has none.
func (m *Manager) ensureGlobalImport() error {
	data, err := os.ReadFile(m.caddyfile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, changed := withGlobalImport(string(data), m.globalImportLine())
	if !changed {
		return nil
	}
	return writeAtomic(m.caddyfile, []byte(out), 0o644)
}

// withGlobalImport returns content with line inside its global options block.
func withGlobalImport(content, line string) (string, bool) {
	tidy := tidyGlobalHead(content)
	content, tidied := tidy, tidy != content
	lines := strings.Split(content, "\n")
	for _, l := range lines {
		if strings.TrimSpace(l) == line {
			return content, tidied
		}
	}
	// The global block is a bare "{" before any site address.
	start := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == "{" {
			start = i
		}
		break
	}
	entry := "\t# Von caddyEvolved verwaltete globale Optionen (WebUI)\n\t" + line
	if start < 0 {
		return "{\n" + entry + "\n}\n\n" + content, true
	}
	depth := 0
	for i := start; i < len(lines); i++ {
		depth += strings.Count(stripComment(lines[i]), "{") - strings.Count(stripComment(lines[i]), "}")
		if depth == 0 {
			out := append([]string{}, lines[:i]...)
			out = append(out, entry)
			out = append(out, lines[i:]...)
			return strings.Join(out, "\n"), true
		}
	}
	// Unbalanced file: leave it alone, caddy validation will name the problem.
	return content, false
}

func stripComment(l string) string {
	if i := strings.Index(l, "#"); i >= 0 {
		return l[:i]
	}
	return l
}

// tidyGlobalHead removes blank lines directly before the global options
// block, the one thing caddy fmt changes in files caddyEvolved wrote
// ("Caddyfile input is not formatted" on every start).
func tidyGlobalHead(content string) string {
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t != "{" {
			return content
		}
		j := i
		for j > 0 && strings.TrimSpace(lines[j-1]) == "" {
			j--
		}
		if j == i {
			return content
		}
		return strings.Join(append(lines[:j:j], lines[i:]...), "\n")
	}
	return content
}

// Placeholder is the stand-in site of a fresh install (G2): written only
// while no site is enabled, removed with the first one.
const Placeholder = "\n# Noch keine Site angelegt – in der WebUI unter \"Sites\" hinzufügen.\n" +
	":2015 {\n\t# Platzhalter-Dienst, damit caddy mit leerer Konfiguration startet\n\trespond \"caddyEvolved: noch keine Site konfiguriert\"\n}\n"

const placeholderMark = `respond "caddyEvolved: noch keine Site konfiguriert"`

// withPlaceholder adds or removes the placeholder block; other content is
// untouched. Only the exact block caddyEvolved wrote is recognised.
func withPlaceholder(content string, want bool) (string, bool) {
	has := strings.Contains(content, placeholderMark)
	switch {
	case want && !has:
		return strings.TrimRight(content, "\n") + "\n" + Placeholder, true
	case !want && has:
		if out := strings.Replace(content, Placeholder, "", 1); out != content {
			return strings.TrimRight(out, "\n") + "\n", true
		}
		// Edited by hand (other comment, spacing): remove the :2015 block alone.
		lines := strings.Split(content, "\n")
		for i, l := range lines {
			if strings.TrimSpace(l) != ":2015 {" {
				continue
			}
			end := i
			for end < len(lines) && strings.TrimSpace(lines[end]) != "}" {
				end++
			}
			if end >= len(lines) || !strings.Contains(strings.Join(lines[i:end], "\n"), placeholderMark) {
				return content, false
			}
			start := i
			if start > 0 && strings.HasPrefix(strings.TrimSpace(lines[start-1]), "# Noch keine Site") {
				start--
			}
			out := append(append([]string{}, lines[:start]...), lines[end+1:]...)
			return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n", true
		}
	}
	return content, false
}

// syncPlaceholder keeps the placeholder only while no site is enabled.
func (m *Manager) syncPlaceholder(doc document) error {
	enabled := false
	for _, s := range doc.Sites {
		enabled = enabled || s.Enabled
	}
	data, err := os.ReadFile(m.caddyfile)
	if err != nil {
		return nil // no main Caddyfile (tests, foreign layout): nothing to keep
	}
	out, changed := withPlaceholder(string(data), !enabled)
	if !changed {
		return nil
	}
	return writeAtomic(m.caddyfile, []byte(out), 0o644)
}
