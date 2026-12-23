// Package i18nsync is the translators' tool behind cmd/i18n-sync (E3): it
// compares every language file with en.json, finds missing, orphaned and
// stale keys, has drafts translated (AI or DeepL) into <lang>.review.json
// for a human to check, and checks placeholders, glossary terms, empty
// strings and texts hard-coded in the UI.
package i18nsync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"caddyevolved/i18n"
)

// Source is the language every other file is compared with.
const Source = "en"

// Flat maps "a.b.c" keys to texts.
type Flat map[string]string

// LoadFlat reads a nested language file.
func LoadFlat(path string) (Flat, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	out := Flat{}
	flatten("", raw, out)
	return out, nil
}

func flatten(prefix string, v map[string]any, out Flat) {
	for k, x := range v {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch t := x.(type) {
		case map[string]any:
			flatten(key, t, out)
		case string:
			out[key] = t
		}
	}
}

// SetNested writes key=text into a nested language file, creating groups.
func SetNested(path string, set Flat) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for key, text := range set {
		parts := strings.Split(key, ".")
		m := raw
		for _, p := range parts[:len(parts)-1] {
			next, ok := m[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				m[p] = next
			}
			m = next
		}
		m[parts[len(parts)-1]] = text
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	// json.Marshal escapes <, > and & – language files keep them readable.
	s := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(out))
	return os.WriteFile(path, []byte(s+"\n"), 0o644)
}

// Hash is the fingerprint of an English text.
func Hash(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:6])
}

// Hashes are per language: key → hash of the English text the translation
// was made from (i18n/.source-hashes.json).
type Hashes map[string]map[string]string

func LoadHashes(path string) Hashes {
	h := Hashes{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &h)
	}
	return h
}

// Adopt notes the English text behind every translation that has no note
// yet (a new language, keys added by hand): they count as current now and
// as stale once the English text changes.
func (h Hashes) Adopt(lang string, en, tr Flat) {
	if h[lang] == nil {
		h[lang] = map[string]string{}
	}
	for k := range tr {
		if src, ok := en[k]; ok && h[lang][k] == "" {
			h[lang][k] = Hash(src)
		}
	}
}

func (h Hashes) Save(path string) error {
	data, _ := json.MarshalIndent(h, "", "  ")
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Report is what a language lacks.
type Report struct {
	Lang    string
	Missing []string // in en, not in lang
	Orphan  []string // in lang, not in en
	Stale   []string // en changed since the translation
}

// Compare finds missing, orphaned and stale keys. A key without a stored
// hash counts as current (files from before the tool).
func Compare(lang string, en, tr Flat, hashes Hashes) Report {
	r := Report{Lang: lang}
	for k, text := range en {
		t, ok := tr[k]
		switch {
		case !ok:
			r.Missing = append(r.Missing, k)
		case t != "" && hashes[lang] != nil && hashes[lang][k] != "" && hashes[lang][k] != Hash(text):
			r.Stale = append(r.Stale, k)
		}
	}
	for k := range tr {
		if _, ok := en[k]; !ok {
			r.Orphan = append(r.Orphan, k)
		}
	}
	sort.Strings(r.Missing)
	sort.Strings(r.Orphan)
	sort.Strings(r.Stale)
	return r
}

// Problem is one failed check.
type Problem struct {
	Lang, Key, Text string
}

func (p Problem) String() string { return p.Lang + " " + p.Key + ": " + p.Text }

// Check validates a translation against English: every key present, no
// empty strings, the same placeholders, glossary terms kept.
func Check(lang string, en, tr Flat, glossary []string) []Problem {
	var out []Problem
	keys := make([]string, 0, len(en))
	for k := range en {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		src := en[k]
		t, ok := tr[k]
		switch {
		case !ok:
			out = append(out, Problem{lang, k, "fehlt"})
			continue
		case strings.TrimSpace(t) == "" && strings.TrimSpace(src) != "":
			out = append(out, Problem{lang, k, "leer"})
			continue
		}
		if a, b := i18n.Placeholders(src), i18n.Placeholders(t); a != b {
			out = append(out, Problem{lang, k, fmt.Sprintf("Platzhalter {%s} statt {%s}", b, a)})
		}
		for _, term := range glossary {
			if containsWord(src, term) && !containsWord(t, term) {
				out = append(out, Problem{lang, k, "Glossar-Begriff „" + term + "“ fehlt (nicht übersetzen)"})
			}
		}
	}
	for _, k := range sortedKeys(tr) {
		if strings.TrimSpace(tr[k]) == "" && strings.TrimSpace(en[k]) != "" {
			if _, inEN := en[k]; !inEN {
				out = append(out, Problem{lang, k, "leer"})
			}
		}
	}
	return out
}

func sortedKeys(f Flat) []string {
	out := make([]string, 0, len(f))
	for k := range f {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var wordRes sync.Map // term → compiled pattern

// containsWord: term as a whole word (letters/digits around it end it).
func containsWord(text, term string) bool {
	if !strings.Contains(text, term) {
		return false
	}
	re, ok := wordRes.Load(term)
	if !ok {
		re, _ = wordRes.LoadOrStore(term, regexp.MustCompile(`(^|[^\pL\pN])`+regexp.QuoteMeta(term)+`($|[^\pL\pN])`))
	}
	return re.(*regexp.Regexp).MatchString(text)
}

// GlossaryTerms reads the terms of i18n/glossary.json that stay English in
// lang (a term lists the languages that have a word of their own for it).
func GlossaryTerms(dir, lang string) []string {
	data, err := os.ReadFile(filepath.Join(dir, "glossary.json"))
	if err != nil {
		return nil
	}
	var g struct {
		Terms []struct {
			Term       string   `json:"term"`
			Translated []string `json:"translated"`
		} `json:"terms"`
	}
	_ = json.Unmarshal(data, &g)
	var out []string
	for _, t := range g.Terms {
		if slices.Contains(t.Translated, lang) {
			continue
		}
		// "Certificate/TLS" names two terms.
		for _, p := range strings.Split(t.Term, "/") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// Languages lists the language files in dir (xx.json, not en, not review).
func Languages(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var out []string
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		if base == Source || strings.Contains(base, ".") || !regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?$`).MatchString(base) {
			continue
		}
		out = append(out, base)
	}
	sort.Strings(out)
	return out
}

// ---------- hard-coded UI texts ----------

var (
	// A text node between tags: >Some words here<
	reJSXText = regexp.MustCompile(`>\s*([^<>{}\n]*[\pL][^<>{}\n]*)\s*<`)
	// A prop with a literal sentence: label="Some words"
	reProp = regexp.MustCompile(`\b(label|hint|placeholder|title|aria-label|alt)="([^"]*\pL[^"]*)"`)
)

// HardCoded is a UI text outside t().
type HardCoded struct {
	File string
	Line int
	Text string
}

// LintUI reports texts of at least two words written directly into .tsx
// files (outside t()). It is a heuristic: code-like strings are skipped.
func LintUI(root string) ([]HardCoded, error) {
	var out []HardCoded
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".tsx") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") || strings.HasPrefix(trim, "/*") {
				continue
			}
			var texts []string
			for _, m := range reJSXText.FindAllStringSubmatch(line, -1) {
				texts = append(texts, m[1])
			}
			for _, m := range reProp.FindAllStringSubmatch(line, -1) {
				texts = append(texts, m[2])
			}
			for _, t := range texts {
				if isSentence(t) {
					rel, _ := filepath.Rel(root, path)
					out = append(out, HardCoded{File: filepath.ToSlash(rel), Line: i + 1, Text: strings.TrimSpace(t)})
				}
			}
		}
		return nil
	})
	return out, err
}

// sameEverywhere are product names, terms of the glossary and commands that
// read the same in every language.
var sameEverywhere = map[string]bool{
	"Access Lists": true, "Audit Log": true, "Home Assistant": true, "Host : Port": true, "Let's Encrypt": true,
	"Maintenance Agent": true, "Rate Limit": true, "Reverse Proxy": true,
	"caddy validate": true, "caddyevolved passwd": true, "chmod 644": true, "systemctl restart caddyevolved": true,
}

func isSentence(t string) bool {
	t = strings.TrimSpace(t)
	words := strings.Fields(t)
	if len(words) < 2 || sameEverywhere[t] {
		return false
	}
	// Paths, PEM markers, code, lists of country codes.
	if strings.ContainsAny(t[:1], "/:-") || t == strings.ToUpper(t) {
		return false
	}
	letters := 0
	for _, r := range t {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || strings.ContainsRune("äöüÄÖÜß", r) {
			letters++
		}
	}
	// Mostly code (operators, braces) is no sentence.
	return letters*2 > len([]rune(t)) && !strings.ContainsAny(t, "=;()[]&|")
}
