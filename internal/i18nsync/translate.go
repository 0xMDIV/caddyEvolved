package i18nsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"caddyevolved/internal/ai"
)

// Item is one text to translate; the key is its context.
type Item struct {
	Key  string `json:"key"`
	Text string `json:"en"`
}

// Translator turns English texts into drafts for lang.
type Translator interface {
	Translate(ctx context.Context, lang string, items []Item, glossary []string) (Flat, error)
}

var langNames = map[string]string{"de": "German", "fr": "French", "es": "Spanish", "it": "Italian", "nl": "Dutch", "pl": "Polish", "pt": "Portuguese"}

// AITranslator uses the provider from caddyEvolved's AI settings.
type AITranslator struct {
	Provider ai.Provider
	// Batch is the number of texts per request (default 40).
	Batch int
}

func (a AITranslator) Translate(ctx context.Context, lang string, items []Item, glossary []string) (Flat, error) {
	name := langNames[lang]
	if name == "" {
		name = lang
	}
	system := "You translate user-interface texts of caddyEvolved, a web UI for the Caddy web server, from English into " + name + ".\n" +
		"Rules: keep every placeholder in braces exactly as it is ({name}, {count, plural, one {...} other {...}} – translate only the words inside the plural branches). " +
		"Keep these technical terms in English, unchanged: " + strings.Join(glossary, ", ") + ". " +
		"Use the informal but neutral tone of a modern admin UI, short and concrete. The key tells you where the text appears.\n" +
		"Answer with ONE JSON object mapping each key to its translation and nothing else."
	batch := a.Batch
	if batch <= 0 {
		batch = 40
	}
	out := Flat{}
	for i := 0; i < len(items); i += batch {
		part := items[i:min(i+batch, len(items))]
		data, _ := json.Marshal(part)
		msg, err := a.Provider.Turn(ctx, system, nil, []ai.Message{{Role: ai.RoleUser, Text: string(data)}})
		if err != nil {
			return out, err
		}
		got, err := parseObject(msg.Text)
		if err != nil {
			return out, fmt.Errorf("Antwort der KI: %w", err)
		}
		for _, it := range part {
			if t, ok := got[it.Key]; ok && strings.TrimSpace(t) != "" {
				out[it.Key] = t
			}
		}
	}
	return out, nil
}

var reJSONObject = regexp.MustCompile(`(?s)\{.*\}`)

func parseObject(text string) (map[string]string, error) {
	m := reJSONObject.FindString(text)
	if m == "" {
		return nil, errors.New("kein JSON-Objekt")
	}
	var out map[string]string
	return out, json.Unmarshal([]byte(m), &out)
}

// DeepL uses the DeepL API. Placeholders and glossary terms are wrapped in
// tags DeepL leaves alone (tag_handling=xml, ignore_tags=x).
type DeepL struct {
	Key    string
	URL    string // default: free or pro endpoint by key suffix ":fx"
	Client *http.Client
}

var rePlaceholder = regexp.MustCompile(`\{[^{}]*(\{[^{}]*\}[^{}]*)*\}`)

func protect(text string, glossary []string) string {
	text = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
	text = rePlaceholder.ReplaceAllStringFunc(text, func(s string) string { return "<x>" + s + "</x>" })
	terms := append([]string(nil), glossary...)
	sort.Slice(terms, func(i, j int) bool { return len(terms[i]) > len(terms[j]) })
	for _, t := range terms {
		re := regexp.MustCompile(`(^|[^\pL\pN>])(` + regexp.QuoteMeta(t) + `)($|[^\pL\pN<])`)
		text = re.ReplaceAllString(text, "${1}<x>${2}</x>${3}")
	}
	return text
}

func unprotect(text string) string {
	text = strings.NewReplacer("<x>", "", "</x>", "").Replace(text)
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(text)
}

func (d DeepL) Translate(ctx context.Context, lang string, items []Item, glossary []string) (Flat, error) {
	url := d.URL
	if url == "" {
		url = "https://api.deepl.com/v2/translate"
		if strings.HasSuffix(d.Key, ":fx") {
			url = "https://api-free.deepl.com/v2/translate"
		}
	}
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	out := Flat{}
	for i := 0; i < len(items); i += 50 {
		part := items[i:min(i+50, len(items))]
		texts := make([]string, len(part))
		for j, it := range part {
			texts[j] = protect(it.Text, glossary)
		}
		body, _ := json.Marshal(map[string]any{"text": texts, "source_lang": "EN", "target_lang": strings.ToUpper(lang),
			"tag_handling": "xml", "ignore_tags": []string{"x"}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return out, err
		}
		req.Header.Set("Authorization", "DeepL-Auth-Key "+d.Key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return out, fmt.Errorf("DeepL: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		var r struct {
			Translations []struct {
				Text string `json:"text"`
			} `json:"translations"`
		}
		if err := json.Unmarshal(data, &r); err != nil || len(r.Translations) != len(part) {
			return out, errors.New("DeepL: unerwartete Antwort")
		}
		for j, it := range part {
			out[it.Key] = unprotect(r.Translations[j].Text)
		}
	}
	return out, nil
}
