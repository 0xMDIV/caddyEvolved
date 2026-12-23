// Package presets holds the recommended configurations ("presets"): ready
// sets of global and site options, with the plugins they need. They are
// JSON files – shipped in builtin/ and optionally the operator's own in
// /etc/caddyevolved/presets/ – and change nothing until applied.
//
// Applying is a JSON merge patch (RFC 7396) on the stored global options
// and on the chosen sites, decoded strictly: a preset naming a field this
// version does not know is refused instead of silently half-applied.
//
// (The AI provider templates in internal/ai are a different thing; this
// type is ConfigPreset to keep the names apart.)
package presets

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"caddyevolved/internal/sites"
)

//go:embed builtin
var builtin embed.FS

// FormatVersion is the preset file format this version reads.
const FormatVersion = 1

// Levels, from harmless to "may break things".
const (
	LevelSafe   = "safe"
	LevelMedium = "medium"
	LevelStrict = "strict"
)

// ConfigPreset is one recommended configuration.
type ConfigPreset struct {
	Version     int    `json:"version"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Level: safe, medium or strict.
	Level string `json:"level"`
	// Risks says what can break, in one or two sentences.
	Risks string `json:"risks,omitempty"`
	// Recommended marks presets worth switching on for most setups.
	Recommended bool `json:"recommended,omitempty"`
	// Plugins the preset needs; they are built from their original
	// repositories, caddyEvolved ships none of them.
	Plugins []PluginRef `json:"plugins,omitempty"`
	// Global is a JSON merge patch on the global options (sites.Global).
	Global json.RawMessage `json:"global,omitempty"`
	// Site is a JSON merge patch on each site it is applied to.
	Site json.RawMessage `json:"site,omitempty"`
	// WildcardFromSites adds a wildcard certificate for every domain the
	// sites use subdomains of (names differ per installation, so no patch).
	WildcardFromSites bool `json:"wildcardFromSites,omitempty"`
	// Includes are other presets applied first (full-hardening).
	Includes []string `json:"includes,omitempty"`
	// Requires names things outside caddyEvolved, e.g. "crowdsec-engine".
	Requires []string `json:"requires,omitempty"`
	// WAFProfile marks a preset as WAF profile for one app (vaultwarden,
	// immich …); the site editor offers these in its WAF section.
	WAFProfile string `json:"wafProfile,omitempty"`
	// App marks a preset as template for one app (id app-<id>).
	App *AppInfo `json:"app,omitempty"`
	// Source is "builtin" or "custom" (set when loading).
	Source string `json:"source"`
}

// AppInfo says how to recognize an app and what it needs.
type AppInfo struct {
	// Images are container image names without registry and tag.
	Images []string `json:"images"`
	// Ports the app listens on in the container; HTTPSPorts speak TLS.
	Ports      []int `json:"ports"`
	HTTPSPorts []int `json:"httpsPorts,omitempty"`
	OwnLogin   bool  `json:"ownLogin,omitempty"`
	WebSocket  bool  `json:"webSocket,omitempty"`
	// Match are texts in the start page that identify the app.
	Match []string `json:"match,omitempty"`
}

// AppID is the id sites carry in their app field, "" for other presets.
func (p ConfigPreset) AppID() string {
	if p.App == nil {
		return ""
	}
	return strings.TrimPrefix(p.ID, "app-")
}

// ForApp finds the template of an app id.
func ForApp(list []ConfigPreset, app string) (ConfigPreset, bool) {
	for _, p := range list {
		if app != "" && p.AppID() == app {
			return p, true
		}
	}
	return ConfigPreset{}, false
}

// PluginRef names a plugin by its catalog id (internal/plugins), or by
// module path for plugins outside the catalog.
type PluginRef struct {
	ID      string `json:"id,omitempty"`
	Module  string `json:"module,omitempty"`
	Version string `json:"version,omitempty"`
	Repo    string `json:"repo,omitempty"`
	License string `json:"license,omitempty"`
}

var reID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Validate checks the fields a preset must have.
func (p ConfigPreset) Validate() error {
	var problems []string
	if p.Version != FormatVersion {
		problems = append(problems, fmt.Sprintf("version %d (erwartet %d)", p.Version, FormatVersion))
	}
	if !reID.MatchString(p.ID) || len(p.ID) > 64 {
		problems = append(problems, "id: englisch, kebab-case (z. B. baseline-hardening)")
	}
	if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Description) == "" {
		problems = append(problems, "name und description fehlen")
	}
	switch p.Level {
	case LevelSafe, LevelMedium, LevelStrict:
	default:
		problems = append(problems, "level: safe, medium oder strict")
	}
	for _, raw := range []json.RawMessage{p.Global, p.Site} {
		if len(raw) > 0 && !isObject(raw) {
			problems = append(problems, "global/site müssen JSON-Objekte sein")
		}
	}
	if len(p.Global) == 0 && len(p.Site) == 0 && len(p.Includes) == 0 && len(p.Plugins) == 0 && !p.WildcardFromSites {
		problems = append(problems, "ändert nichts")
	}
	if len(problems) > 0 {
		return fmt.Errorf("Preset %q: %s", p.ID, strings.Join(problems, "; "))
	}
	return nil
}

func isObject(raw json.RawMessage) bool {
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil
}

// Load reads the shipped presets and those in customDir ("" for none).
// A custom preset with the id of a shipped one replaces it. Broken files
// are reported, the rest still loads.
func Load(customDir string) ([]ConfigPreset, []error) {
	byID := map[string]ConfigPreset{}
	var errs []error
	entries, _ := builtin.ReadDir("builtin")
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, _ := builtin.ReadFile("builtin/" + e.Name())
		p, err := parse(data, "builtin")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		byID[p.ID] = p
	}
	if customDir != "" {
		files, _ := filepath.Glob(filepath.Join(customDir, "*.json"))
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err == nil {
				var p ConfigPreset
				if p, err = parse(data, "custom"); err == nil {
					byID[p.ID] = p
					continue
				}
			}
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
		}
	}
	out := make([]ConfigPreset, 0, len(byID))
	for _, p := range byID {
		out = append(out, p)
	}
	order := map[string]int{LevelSafe: 0, LevelMedium: 1, LevelStrict: 2}
	sort.Slice(out, func(i, j int) bool {
		if order[out[i].Level] != order[out[j].Level] {
			return order[out[i].Level] < order[out[j].Level]
		}
		return out[i].ID < out[j].ID
	})
	return out, errs
}

func parse(data []byte, source string) (ConfigPreset, error) {
	var p ConfigPreset
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	p.Source = source
	return p, p.Validate()
}

// Find returns the preset with id.
func Find(list []ConfigPreset, id string) (ConfigPreset, bool) {
	for _, p := range list {
		if p.ID == id {
			return p, true
		}
	}
	return ConfigPreset{}, false
}

// Result is a preset applied to a copy of the configuration.
type Result struct {
	Global        sites.Global
	GlobalChanged bool
	Sites         []sites.Site
	// ChangedSites are the ids of sites whose definition changed.
	ChangedSites []string
}

// ErrUnknownField means the preset needs a newer caddyEvolved.
var ErrUnknownField = errors.New("Preset nutzt Optionen, die diese caddyEvolved-Version nicht kennt")

// Apply applies p (and its includes) to g and to the sites named in
// siteIDs (all sites if siteIDs is nil and the preset has a site part).
func Apply(all []ConfigPreset, p ConfigPreset, g sites.Global, list []sites.Site, siteIDs []string) (Result, error) {
	chain, err := resolve(all, p, nil)
	if err != nil {
		return Result{}, err
	}
	res := Result{Global: g, Sites: append([]sites.Site(nil), list...)}
	want := map[string]bool{}
	for _, id := range siteIDs {
		want[id] = true
	}
	for _, id := range siteIDs {
		if !slicesContainsSite(list, id) {
			return Result{}, fmt.Errorf("Site %q: %w", id, os.ErrNotExist)
		}
	}
	for _, step := range chain {
		if len(step.Global) > 0 {
			if err := patch(&res.Global, step.Global); err != nil {
				return Result{}, fmt.Errorf("%s (global): %w", step.ID, err)
			}
		}
		if step.WildcardFromSites {
			wc, err := sites.WildcardsFromSites(res.Sites, res.Global.Wildcards)
			if err != nil {
				return Result{}, fmt.Errorf("%s: %w", step.ID, err)
			}
			res.Global.Wildcards = wc
		}
		if len(step.Site) > 0 {
			for i := range res.Sites {
				if siteIDs != nil && !want[res.Sites[i].ID] {
					continue
				}
				if err := patch(&res.Sites[i], step.Site); err != nil {
					return Result{}, fmt.Errorf("%s (Site %s): %w", step.ID, res.Sites[i].ID, err)
				}
			}
		}
	}
	res.Global.Normalize()
	res.GlobalChanged = !sameJSON(g, res.Global)
	for i := range res.Sites {
		res.Sites[i].Normalize()
		if !sameJSON(list[i], res.Sites[i]) {
			res.ChangedSites = append(res.ChangedSites, res.Sites[i].ID)
		}
	}
	return res, nil
}

func slicesContainsSite(list []sites.Site, id string) bool {
	for _, s := range list {
		if s.ID == id {
			return true
		}
	}
	return false
}

// resolve orders includes before the preset; cycles are refused.
func resolve(all []ConfigPreset, p ConfigPreset, seen []string) ([]ConfigPreset, error) {
	for _, s := range seen {
		if s == p.ID {
			return nil, fmt.Errorf("Preset %q schließt sich selbst ein", p.ID)
		}
	}
	seen = append(seen, p.ID)
	var out []ConfigPreset
	for _, id := range p.Includes {
		inc, ok := Find(all, id)
		if !ok {
			return nil, fmt.Errorf("Preset %q: eingeschlossenes Preset %q fehlt", p.ID, id)
		}
		sub, err := resolve(all, inc, seen)
		if err != nil {
			return nil, err
		}
		out = append(out, sub...)
	}
	return append(out, p), nil
}

// patch merges raw into *dst (JSON merge patch) and decodes strictly.
func patch[T any](dst *T, raw json.RawMessage) error {
	cur, err := json.Marshal(*dst)
	if err != nil {
		return err
	}
	var doc, p any
	if err := json.Unmarshal(cur, &doc); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	merged, err := json.Marshal(MergePatch(doc, p))
	if err != nil {
		return err
	}
	var next T
	dec := json.NewDecoder(bytes.NewReader(merged))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&next); err != nil {
		return fmt.Errorf("%w: %v", ErrUnknownField, err)
	}
	*dst = next
	return nil
}

// MergePatch implements RFC 7396: objects merge key by key, null removes a
// key, everything else (arrays included) replaces.
func MergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	} else {
		cp := make(map[string]any, len(t))
		for k, v := range t {
			cp[k] = v
		}
		t = cp
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
			continue
		}
		t[k] = MergePatch(t[k], v)
	}
	return t
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
