// Command i18n-sync is the translators' tool (E3):
//
//	go run ./cmd/i18n-sync                 report missing, orphaned, stale keys
//	go run ./cmd/i18n-sync -check          fail on missing keys, wrong placeholders, lost glossary terms, empty texts
//	go run ./cmd/i18n-sync -translate ai   drafts for missing/stale keys into i18n/<lang>.review.json
//	go run ./cmd/i18n-sync -accept         take the reviewed drafts into i18n/<lang>.json
//
// -translate ai uses the AI settings file (-ai-config, default
// /etc/caddyevolved/ai.json); -translate deepl reads DEEPL_API_KEY.
// Nothing translated goes live unreviewed: drafts only land in the
// .review.json file, which a human edits and then accepts.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"caddyevolved/internal/ai"
	"caddyevolved/internal/i18nsync"
)

func main() {
	dir := flag.String("dir", "i18n", "folder with the language files")
	ui := flag.String("ui", "ui/src", "UI sources for the hard-coded text lint")
	lang := flag.String("lang", "", "only this language (default: all)")
	check := flag.Bool("check", false, "fail on problems (for CI)")
	strict := flag.Bool("strict-lint", false, "with -check: hard-coded UI texts fail too")
	translate := flag.String("translate", "", "ai or deepl: write drafts for missing and stale keys")
	aiConfig := flag.String("ai-config", "/etc/caddyevolved/ai.json", "AI settings for -translate ai")
	accept := flag.Bool("accept", false, "take <lang>.review.json into <lang>.json")
	flag.Parse()
	if err := run(*dir, *ui, *lang, *check, *strict, *translate, *aiConfig, *accept); err != nil {
		fmt.Fprintln(os.Stderr, "i18n-sync:", err)
		os.Exit(1)
	}
}

func run(dir, ui, only string, check, strict bool, translate, aiConfig string, accept bool) error {
	en, err := i18nsync.LoadFlat(filepath.Join(dir, "en.json"))
	if err != nil {
		return err
	}
	langs := i18nsync.Languages(dir)
	if only != "" {
		langs = []string{only}
	}
	hashPath := filepath.Join(dir, ".source-hashes.json")
	hashes := i18nsync.LoadHashes(hashPath)
	failed := false
	for _, l := range langs {
		glossary := i18nsync.GlossaryTerms(dir, l)
		path := filepath.Join(dir, l+".json")
		review := filepath.Join(dir, l+".review.json")
		if _, err := os.Stat(path); os.IsNotExist(err) {
			_ = os.WriteFile(path, []byte("{}\n"), 0o644) // a new language starts empty
		}
		if accept {
			n, err := acceptReview(path, review, en, glossary, hashes, l)
			if err != nil {
				return err
			}
			fmt.Printf("%s: %d Entwürfe übernommen\n", l, n)
			continue
		}
		tr, err := i18nsync.LoadFlat(path)
		if err != nil {
			return err
		}
		if hashes[l] == nil {
			// First run: everything there now counts as current.
			hashes[l] = map[string]string{}
			for k := range tr {
				if src, ok := en[k]; ok {
					hashes[l][k] = i18nsync.Hash(src)
				}
			}
		}
		r := i18nsync.Compare(l, en, tr, hashes)
		done := len(en) - len(r.Missing) - len(r.Stale)
		fmt.Printf("%s: %d/%d Keys (%.0f %%), %d fehlen, %d veraltet, %d verwaist\n", l, done, len(en), 100*float64(done)/float64(max(len(en), 1)), len(r.Missing), len(r.Stale), len(r.Orphan))
		for _, k := range r.Missing {
			fmt.Println("  fehlt:    ", k)
		}
		for _, k := range r.Stale {
			fmt.Println("  veraltet: ", k)
		}
		for _, k := range r.Orphan {
			fmt.Println("  verwaist: ", k)
		}
		if translate != "" && len(r.Missing)+len(r.Stale) > 0 {
			t, err := translator(translate, aiConfig)
			if err != nil {
				return err
			}
			var items []i18nsync.Item
			for _, k := range append(r.Missing, r.Stale...) {
				items = append(items, i18nsync.Item{Key: k, Text: en[k]})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			drafts, err := t.Translate(ctx, l, items, glossary)
			cancel()
			if err != nil {
				return err
			}
			if err := writeReview(review, drafts); err != nil {
				return err
			}
			fmt.Printf("%s: %d Entwürfe in %s – prüfen, dann -accept\n", l, len(drafts), review)
		}
		if check {
			problems := i18nsync.Check(l, en, tr, glossary)
			for _, p := range problems {
				fmt.Println("  FEHLER", p)
			}
			failed = failed || len(problems) > 0
		}
	}
	if err := hashes.Save(hashPath); err != nil {
		return err
	}
	if check && ui != "" {
		hits, err := i18nsync.LintUI(ui)
		if err != nil {
			return err
		}
		fmt.Printf("UI: %d fest codierte Texte außerhalb von t()\n", len(hits))
		perFile := map[string]int{}
		for _, h := range hits {
			perFile[h.File]++
		}
		files := make([]string, 0, len(perFile))
		for f := range perFile {
			files = append(files, f)
		}
		sort.Slice(files, func(i, j int) bool { return perFile[files[i]] > perFile[files[j]] })
		for _, f := range files {
			fmt.Printf("  %4d  %s\n", perFile[f], f)
		}
		failed = failed || (strict && len(hits) > 0)
	}
	if failed {
		return fmt.Errorf("Prüfung fehlgeschlagen")
	}
	return nil
}

func translator(kind, aiConfig string) (i18nsync.Translator, error) {
	switch kind {
	case "ai":
		c, err := ai.LoadConfig(aiConfig)
		if err != nil {
			return nil, err
		}
		if !c.Configured() {
			return nil, fmt.Errorf("KI nicht eingerichtet (%s)", aiConfig)
		}
		p, err := ai.NewProvider(c)
		if err != nil {
			return nil, err
		}
		return i18nsync.AITranslator{Provider: p}, nil
	case "deepl":
		key := os.Getenv("DEEPL_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("DEEPL_API_KEY fehlt")
		}
		return i18nsync.DeepL{Key: key}, nil
	}
	return nil, fmt.Errorf("-translate: ai oder deepl")
}

// writeReview merges drafts into the review file (flat key → text).
func writeReview(path string, drafts i18nsync.Flat) error {
	cur := i18nsync.Flat{}
	if f, err := i18nsync.LoadFlat(path); err == nil {
		cur = f
	}
	for k, v := range drafts {
		cur[k] = v
	}
	return writeFlat(path, cur)
}

func writeFlat(path string, f i18nsync.Flat) error {
	_ = os.WriteFile(path, []byte("{}\n"), 0o644)
	return i18nsync.SetNested(path, f)
}

// acceptReview checks the reviewed drafts and takes them over; drafts
// that fail the checks stay in the review file.
func acceptReview(path, review string, en i18nsync.Flat, glossary []string, hashes i18nsync.Hashes, lang string) (int, error) {
	drafts, err := i18nsync.LoadFlat(review)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	good, keep := i18nsync.Flat{}, i18nsync.Flat{}
	for k, v := range drafts {
		src, ok := en[k]
		if !ok {
			continue
		}
		if p := i18nsync.Check(lang, i18nsync.Flat{k: src}, i18nsync.Flat{k: v}, glossary); len(p) > 0 {
			for _, x := range p {
				fmt.Println("  bleibt im Entwurf:", x)
			}
			keep[k] = v
			continue
		}
		good[k] = v
	}
	if err := i18nsync.SetNested(path, good); err != nil {
		return 0, err
	}
	if hashes[lang] == nil {
		hashes[lang] = map[string]string{}
	}
	for k := range good {
		hashes[lang][k] = i18nsync.Hash(en[k])
	}
	if len(keep) == 0 {
		return len(good), os.Remove(review)
	}
	return len(good), writeFlat(review, keep)
}
