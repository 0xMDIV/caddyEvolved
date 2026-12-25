package sites

import (
	"fmt"
	"strings"
)

// Security header levels of a site (opt-in; "" means off).
const (
	HeadersOff      = ""
	HeadersStandard = "standard"
	HeadersStrict   = "strict"
)

// renderSecurityHeaders writes the header block for the level. Headers the
// app sets itself win where a level only suggests a default (?Field).
// Deleting a field makes caddy defer the block, so it also applies to
// what the backend sends.
func renderSecurityHeaders(s Site) string {
	if s.SecurityHeaders == HeadersOff || s.Mode == ModeRaw {
		return ""
	}
	strict := s.SecurityHeaders == HeadersStrict
	var lines []string
	if s.TLS != TLSOff {
		hsts := "max-age=63072000; includeSubDomains"
		if strict {
			hsts += "; preload"
		}
		lines = append(lines, fmt.Sprintf("Strict-Transport-Security %q", hsts))
	}
	lines = append(lines, "X-Content-Type-Options nosniff")
	if strict {
		lines = append(lines,
			"Referrer-Policy no-referrer",
			"?X-Frame-Options SAMEORIGIN",
			"?Cross-Origin-Opener-Policy same-origin",
			"?Cross-Origin-Resource-Policy same-origin",
		)
	} else {
		lines = append(lines, "?Referrer-Policy strict-origin-when-cross-origin")
	}
	lines = append(lines,
		`?Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()"`,
		`X-Robots-Tag "noindex, nofollow"`,
		"-Server",
		"-X-Powered-By",
	)
	var b strings.Builder
	b.WriteString("\theader {\n")
	for _, l := range lines {
		if strings.HasPrefix(l, "?") {
			continue
		}
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString("\t}\n")
	// Each default needs its own response matcher. Grouping them lets a
	// single existing upstream header suppress unrelated defaults.
	for _, l := range lines {
		if strings.HasPrefix(l, "?") {
			b.WriteString("\theader " + l + "\n")
		}
	}
	return b.String()
}
