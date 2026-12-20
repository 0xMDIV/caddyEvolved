// Package i18n holds the translation catalogs of the WebUI, the API errors,
// the CLI and the notifications: one JSON file per language in this folder,
// shared with the UI (ui/src/i18n.tsx imports the same files).
//
// en.json is the source and always complete. A key missing in another
// language falls back to English, never to an empty text. Placeholders are
// {name}; plurals use {count, plural, one {# file} other {# files}}.
//
// IDs, API fields, preset names, block reasons, MCP tool texts, generated
// Caddyfile comments and log output stay English and are not translated.
// Terms listed in glossary.json stay English in every language.
//
// The package lives next to the JSON files (not under internal/) because
// go:embed cannot reach into parent directories.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed *.json
var files embed.FS

// Source is the language every key exists in.
const Source = "en"

// Catalog is a set of flattened catalogs ("a.b.c" -> text) by language.
type Catalog struct {
	flat map[string]map[string]string
}

// Default holds the catalogs shipped in this folder.
var Default = mustLoad()

func mustLoad() *Catalog {
	raw := map[string]string{}
	entries, _ := files.ReadDir(".")
	for _, e := range entries {
		lang, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !isLanguage(lang) {
			continue
		}
		data, err := files.ReadFile(e.Name())
		if err != nil {
			panic(err)
		}
		raw[lang] = string(data)
	}
	return mustCatalog(raw)
}

// isLanguage accepts "de", "pt-BR"; glossary.json, de.review.json and
// similar files are not languages.
var reLang = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?$`)

func isLanguage(s string) bool { return reLang.MatchString(s) }

func mustCatalog(raw map[string]string) *Catalog {
	c := &Catalog{flat: map[string]map[string]string{}}
	for lang, data := range raw {
		var tree map[string]any
		if err := json.Unmarshal([]byte(data), &tree); err != nil {
			panic(fmt.Sprintf("i18n/%s.json: %v", lang, err))
		}
		flat := map[string]string{}
		flatten("", tree, flat)
		c.flat[lang] = flat
	}
	if c.flat[Source] == nil {
		c.flat[Source] = map[string]string{}
	}
	return c
}

func flatten(prefix string, v map[string]any, out map[string]string) {
	for k, x := range v {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch t := x.(type) {
		case string:
			out[key] = t
		case map[string]any:
			flatten(key, t, out)
		}
	}
}

// Languages lists the available languages, English first.
func (c *Catalog) Languages() []string {
	out := []string{Source}
	for l := range c.flat {
		if l != Source {
			out = append(out, l)
		}
	}
	sort.Strings(out[1:])
	return out
}

// Has reports whether lang is available.
func (c *Catalog) Has(lang string) bool { _, ok := c.flat[lang]; return ok }

// Keys returns the flattened catalog of a language (copy).
func (c *Catalog) Keys(lang string) map[string]string {
	out := map[string]string{}
	for k, v := range c.flat[lang] {
		out[k] = v
	}
	return out
}

// T translates key into lang with params. Missing in lang: English; missing
// in English too: the key itself.
func (c *Catalog) T(lang, key string, params map[string]any) string {
	text, ok := c.flat[lang][key]
	if !ok || text == "" {
		lang = Source
		text, ok = c.flat[Source][key]
	}
	if !ok || text == "" {
		return key
	}
	return format(lang, text, params)
}

// T translates with the shipped catalogs.
func T(lang, key string, params map[string]any) string { return Default.T(lang, key, params) }

var (
	rePlural = regexp.MustCompile(`\{(\w+), plural,((?:\s*(?:=\d+|zero|one|two|few|many|other)\s*\{[^{}]*\})+)\s*\}`)
	reCase   = regexp.MustCompile(`(=\d+|zero|one|two|few|many|other)\s*\{([^{}]*)\}`)
	reParam  = regexp.MustCompile(`\{(\w+)\}`)
)

func format(lang, text string, params map[string]any) string {
	text = rePlural.ReplaceAllStringFunc(text, func(m string) string {
		sub := rePlural.FindStringSubmatch(m)
		n, ok := number(params[sub[1]])
		if !ok {
			return m
		}
		cases := map[string]string{}
		for _, c := range reCase.FindAllStringSubmatch(sub[2], -1) {
			cases[c[1]] = c[2]
		}
		form, ok := cases["="+strconv.FormatFloat(n, 'f', -1, 64)]
		if !ok {
			form, ok = cases[pluralCategory(lang, n)]
		}
		if !ok {
			form = cases["other"]
		}
		return strings.ReplaceAll(form, "#", strconv.FormatFloat(n, 'f', -1, 64))
	})
	return reParam.ReplaceAllStringFunc(text, func(m string) string {
		name := m[1 : len(m)-1]
		if v, ok := params[name]; ok {
			return fmt.Sprint(v)
		}
		return m
	})
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case uint:
		return float64(n), true
	}
	return 0, false
}

// pluralCategory covers the languages shipped so far (one/other); others
// fall back to "other" unless they list explicit =n cases.
func pluralCategory(lang string, n float64) string {
	switch strings.SplitN(lang, "-", 2)[0] {
	case "fr", "pt":
		if n >= 0 && n < 2 {
			return "one"
		}
		return "other"
	default:
		if n == 1 {
			return "one"
		}
		return "other"
	}
}

// placeholders lists the {names} of a text in a stable form, for checks.
func placeholders(text string) string {
	set := map[string]bool{}
	for _, m := range rePlural.FindAllStringSubmatch(text, -1) {
		set[m[1]] = true
	}
	stripped := rePlural.ReplaceAllString(text, "")
	for _, m := range reParam.FindAllStringSubmatch(stripped, -1) {
		set[m[1]] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Placeholders is exported for the sync tool (scripts/i18n-sync).
func Placeholders(text string) string { return placeholders(text) }

// Match picks the best available language for an Accept-Language header.
func (c *Catalog) Match(accept string) string {
	type cand struct {
		lang string
		q    float64
	}
	var cs []cand
	for i, part := range strings.Split(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag, qs, _ := strings.Cut(part, ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(qs), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		cs = append(cs, cand{strings.TrimSpace(tag), q - float64(i)*1e-6})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].q > cs[j].q })
	for _, x := range cs {
		if c.Has(x.lang) {
			return x.lang
		}
		if base := strings.SplitN(x.lang, "-", 2)[0]; c.Has(base) {
			return base
		}
	}
	return Source
}

// Detect chooses the CLI language: the flag value, CADDYEVOLVED_LANG, then
// LC_ALL/LC_MESSAGES/LANG ("de_DE.UTF-8"), else English.
func Detect(flag string) string {
	for _, v := range []string{flag, os.Getenv("CADDYEVOLVED_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
		v = strings.TrimSpace(v)
		if v == "" || v == "C" || v == "POSIX" {
			continue
		}
		v, _, _ = strings.Cut(v, ".")
		v = strings.ReplaceAll(v, "_", "-")
		if l := Default.Match(v); l != Source || strings.HasPrefix(v, "en") {
			return l
		}
	}
	return Source
}

// Glossary returns the terms that stay English in every language.
func Glossary() []Term {
	data, err := files.ReadFile("glossary.json")
	if err != nil {
		return nil
	}
	var g struct {
		Terms []Term `json:"terms"`
	}
	json.Unmarshal(data, &g)
	return g.Terms
}

// Term is one glossary entry.
type Term struct {
	Term string `json:"term"`
	Note string `json:"note"`
}
