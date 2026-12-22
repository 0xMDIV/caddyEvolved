package sites

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"

	"caddyevolved/i18n"
	"caddyevolved/internal/ipspec"
)

// Error pages and maintenance mode (I3). Both only answer browsers with
// HTML; apps and API clients get the bare status code as before. Answers of
// the backend itself are never replaced, only errors caddy raises.

// Maintenance shows a page instead of the site.
type Maintenance struct {
	Enabled bool `json:"enabled"`
	// Text replaces the standard sentence on the page.
	Text string `json:"text,omitempty"`
	// Until is the planned end; caddyEvolved then switches the mode off.
	Until time.Time `json:"until,omitzero"`
	// NoBypass also shows the page to the LAN and the own home address.
	NoBypass bool `json:"noBypass,omitempty"`
	// Auto shows the page while the backend does not answer.
	Auto bool `json:"auto,omitempty"`
}

// maxMaintenanceText keeps the page a note, not a website.
const maxMaintenanceText = 500

// Due reports whether the planned end has passed.
func (m *Maintenance) Due(now time.Time) bool {
	return m != nil && m.Enabled && !m.Until.IsZero() && !now.Before(m.Until)
}

func (s *Site) normalizeMaintenance() {
	m := s.Maintenance
	if m == nil {
		return
	}
	c := *m
	c.Text = normText(strings.TrimSpace(c.Text))
	if !c.Until.IsZero() {
		c.Until = c.Until.UTC().Truncate(time.Second)
	}
	s.Maintenance = &c
	if c == (Maintenance{}) {
		s.Maintenance = nil
	}
}

func (m *Maintenance) validate() []string {
	if m != nil && len([]rune(m.Text)) > maxMaintenanceText {
		return []string{fmt.Sprintf("Wartungsmodus: Text höchstens %d Zeichen", maxMaintenanceText)}
	}
	return nil
}

// ErrorPagesFileName lies in the sites dir without the .caddy suffix, so
// caddy only loads it where a site imports it.
const ErrorPagesFileName = "_caddyevolved-errors.inc"

// ErrorPagesFile is the file with the shared error pages.
func (m *Manager) ErrorPagesFile() string { return filepath.Join(m.dir, ErrorPagesFileName) }

// syncErrorPages writes or removes the shared pages.
func (m *Manager) syncErrorPages() error {
	want := RenderErrorPages(m.opt)
	if want != "" {
		return writeAtomic(m.ErrorPagesFile(), []byte(want), 0o644)
	}
	if err := os.Remove(m.ErrorPagesFile()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

var errorPageCodes = []int{403, 404, 429, 502, 503, 504}

// pageLanguages are the languages a visitor can get: German when the
// browser asks for it first, otherwise English.
var pageLanguages = []string{"de", "en"}

func langMatcher(lang string) string {
	if lang == "de" {
		return "header_regexp Accept-Language (?i)^de"
	}
	return "not header_regexp Accept-Language (?i)^de"
}

// RenderErrorPages is the content of the shared file, "" while switched off.
func RenderErrorPages(o Options) string {
	if !o.Global.ErrorPages {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Fehlerseiten – verwaltet von caddyEvolved. Wird überschrieben.\n")
	for _, code := range errorPageCodes {
		for _, lang := range pageLanguages {
			name := fmt.Sprintf("@cev_error_%d_%s", code, lang)
			fmt.Fprintf(&b, "%s {\n\texpression `{err.status_code} == %d`\n\theader Accept *text/html*\n\t%s\n}\n", name, code, langMatcher(lang))
			key := fmt.Sprintf("pages.e%d.", code)
			page := pageHTML(lang, fmt.Sprint(code), i18n.T(lang, key+"title", nil), html.EscapeString(i18n.T(lang, key+"text", nil)), "")
			b.WriteString(pageHandler(name, page, code, ""))
		}
	}
	return b.String()
}

// pageHandler answers with a page. The site's own security headers may
// forbid inline styles, so the page brings its own policy.
func pageHandler(matcher, page string, code int, extra string) string {
	return fmt.Sprintf("handle %s {\n\theader {\n\t\tContent-Type \"text/html; charset=utf-8\"\n\t\tCache-Control no-store\n\t\tContent-Security-Policy \"default-src 'none'; style-src 'unsafe-inline'\"\n%s\t}\n\trespond \"%s\" %d\n}\n", matcher, extra, page, code)
}

// PageCSS styles the small pages caddyEvolved shows to visitors.
const PageCSS = "body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f7f9;color:#1b1f24;font:16px/1.5 system-ui,sans-serif}" +
	"main{max-width:32rem;padding:2rem}p{color:#57606a;margin:.5rem 0}h1{font-size:1.5rem;margin:0}small{font:600 .875rem ui-monospace,monospace;color:#57606a}" +
	"@media(prefers-color-scheme:dark){body{background:#0f1216;color:#e6e9ed}p,small{color:#9aa4af}}"

// pageHTML builds one page on a single line without double quotes, as it
// ends up in a quoted Caddyfile string. text and note are HTML already.
func pageHTML(lang, code, title, text, note string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html><html lang=%s><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=robots content=noindex><title>%s</title><style>%s</style><main>", lang, html.EscapeString(title), PageCSS)
	if code != "" {
		fmt.Fprintf(&b, "<small>%s</small>", code)
	}
	fmt.Fprintf(&b, "<h1>%s</h1><p>%s</p>", html.EscapeString(title), text)
	if note != "" {
		fmt.Fprintf(&b, "<p>%s</p>", note)
	}
	b.WriteString("</main></html>")
	return b.String()
}

// pageText makes operator text safe inside HTML, a quoted Caddyfile string
// and caddy's {placeholder} replacement.
func pageText(s string) string {
	s = html.EscapeString(s) // also turns " into &#34;
	return strings.NewReplacer("{", "&#123;", "}", "&#125;", "\\", "&#92;", "`", "&#96;", "\r", "", "\n", "<br>").Replace(s)
}

// maintenancePages are the pages of the maintenance mode.
func maintenancePages(m Maintenance, name, conditions string) string {
	var until time.Time
	if m.Enabled && !m.Until.IsZero() {
		until = m.Until.Local()
	}
	return visitorPages("maintenance", m.Text, until, name, conditions)
}

// visitorPages are the two language variants of a 503 page (texts in the
// catalog under pages.<kind>) as handlers under matcher names starting with
// name; conditions are the lines both share. until is shown in its own zone.
func visitorPages(kind, own string, until time.Time, name, conditions string) string {
	var b strings.Builder
	retry := ""
	if !until.IsZero() {
		retry = fmt.Sprintf("\t\tRetry-After \"%s\"\n", until.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	}
	key := "pages." + kind + "."
	for _, lang := range pageLanguages {
		text := pageText(own)
		if text == "" {
			text = html.EscapeString(i18n.T(lang, key+"text", nil))
		}
		note := ""
		if retry != "" {
			format := "2006-01-02 15:04 MST"
			if lang == "de" {
				format = "02.01.2006 15:04 MST"
			}
			note = html.EscapeString(i18n.T(lang, key+"until", map[string]any{"time": until.Format(format)}))
		}
		fmt.Fprintf(&b, "%s_%s {\n%s\theader Accept *text/html*\n\t%s\n}\n", name, lang, conditions, langMatcher(lang))
		b.WriteString(pageHandler(name+"_"+lang, pageHTML(lang, "", i18n.T(lang, key+"title", nil), text, note), 503, retry))
	}
	fmt.Fprintf(&b, "%s {\n%s}\nhandle %s {\n", name, conditions, name)
	if retry != "" {
		b.WriteString("\theader " + strings.TrimSpace(retry) + "\n")
	}
	b.WriteString("\trespond 503\n}\n")
	return b.String()
}

// renderMaintenance answers everything but the own network with the page. It
// comes after the file guard, so protected paths stay 404.
func renderMaintenance(s Site, opt Options) string {
	if s.Maintenance == nil || !s.Maintenance.Enabled {
		return ""
	}
	cond := fmt.Sprintf("\tpath %s /*\n", guardPad)
	if !s.Maintenance.NoBypass {
		cond += "\tnot client_ip " + strings.Join(opt.caddyRanges([]string{ipspec.Private, "home"}), " ") + "\n"
	}
	return "\t# Wartungsmodus\n" + indent(strings.TrimRight(maintenancePages(*s.Maintenance, "@cev_maintenance", cond), "\n"))
}

// errorPagesOn: the site shows the shared pages.
func (s Site) errorPagesOn(opt Options) bool {
	return opt.Global.ErrorPages && !s.NoErrorPages && opt.ErrorPagesPath != "" && s.Mode != ModeRedirect && !s.ownErrors()
}

// ownErrors: the operator handles errors in the expert fields.
func (s Site) ownErrors() bool {
	return strings.Contains(s.Extra, "handle_errors") || strings.Contains(s.Raw, "handle_errors")
}

// renderErrors is the site's handle_errors block, "" if it needs none.
func renderErrors(s Site, opt Options) string {
	auto := s.Maintenance != nil && s.Maintenance.Auto && s.Mode == ModeProxy && !s.ownErrors()
	if !auto && !s.errorPagesOn(opt) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\thandle_errors {\n")
	if auto {
		// Raised by caddy itself: backend unreachable, all health checks
		// failed or no answer in time.
		b.WriteString("\t\t# Wartungsseite, solange das Backend nicht antwortet\n")
		b.WriteString(indent(indent(strings.TrimRight(maintenancePages(*s.Maintenance, "@cev_down", "\texpression `{err.status_code} in [502, 503, 504]`\n"), "\n"))))
	}
	if s.errorPagesOn(opt) {
		fmt.Fprintf(&b, "\t\timport %s\n", filepath.ToSlash(opt.ErrorPagesPath))
	}
	b.WriteString("\t}\n")
	return b.String()
}

// refuse ends a request with 403. As an error it reaches the error pages;
// without them the text goes out directly.
func refuse(asError bool, matcher, text string) string {
	verb := "respond"
	if asError {
		verb = "error"
	}
	return fmt.Sprintf("\t\t%s %s %q 403\n", verb, matcher, text)
}
