package presets

import (
	"slices"
	"strings"
)

// ImageName strips registry, tag and digest: "ghcr.io/x/y:1@sha256:…" → "x/y".
// Docker's official images become library/<name>.
func ImageName(image string) string {
	image, _, _ = strings.Cut(strings.ToLower(image), "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	parts := strings.Split(image, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	if len(parts) == 1 {
		return "library/" + parts[0]
	}
	return strings.Join(parts, "/")
}

// ByImage finds the app template for a container image.
func ByImage(list []ConfigPreset, image string) (ConfigPreset, bool) {
	name := ImageName(image)
	for _, p := range list {
		if p.App != nil && slices.Contains(p.App.Images, name) {
			return p, true
		}
	}
	return ConfigPreset{}, false
}

// ByPage finds the app whose text appears in its start page.
func ByPage(list []ConfigPreset, body string) (ConfigPreset, bool) {
	for _, p := range list {
		if p.App == nil {
			continue
		}
		for _, m := range p.App.Match {
			if strings.Contains(body, m) {
				return p, true
			}
		}
	}
	return ConfigPreset{}, false
}
