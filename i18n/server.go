package i18n

import (
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The Go code writes its messages in German, the "server" part of the
// catalogs holds each of them once more with {a}, {b} … for the values.
// They are translated where they leave the program (API answer, terminal,
// notification). That way events stored earlier follow the chosen language
// too, and the code reads as before. internal/i18nsync has the test that
// every German text in the code is in the catalog.

// ServerSource is the language the Go code writes in.
const ServerSource = "de"

const serverPrefix = "server."

type serverPattern struct {
	key   string
	lits  []string // literal parts around the values, len = values + 1
	names []string
	size  int // bytes of literal text; the most specific pattern wins
}

type serverIndex struct {
	exact    map[string]string // text → key
	patterns []serverPattern
	columns  []serverPattern // those with a gap in the text
}

var reValue = regexp.MustCompile(`\{([a-z])\}`)

var serverTexts = sync.OnceValue(func() *serverIndex {
	ix := &serverIndex{exact: map[string]string{}}
	for key, text := range Default.flat[ServerSource] {
		if !strings.HasPrefix(key, serverPrefix) {
			continue
		}
		locs := reValue.FindAllStringSubmatchIndex(text, -1)
		if len(locs) == 0 {
			ix.exact[text] = key
			continue
		}
		p := serverPattern{key: key}
		at := 0
		for _, l := range locs {
			p.lits = append(p.lits, text[at:l[0]])
			p.names = append(p.names, text[l[2]:l[3]])
			at = l[1]
		}
		p.lits = append(p.lits, text[at:])
		for _, l := range p.lits {
			p.size += len(l)
		}
		ix.patterns = append(ix.patterns, p)
	}
	slices.SortFunc(ix.patterns, func(a, b serverPattern) int {
		if a.size != b.size {
			return b.size - a.size
		}
		return strings.Compare(a.key, b.key)
	})
	for _, p := range ix.patterns {
		if slices.ContainsFunc(p.lits, func(l string) bool { return strings.Contains(l, "  ") }) {
			ix.columns = append(ix.columns, p)
		}
	}
	return ix
})

// match returns the values of a text built from the pattern.
func (p *serverPattern) match(s string) ([]string, bool) {
	if len(s) <= p.size || !strings.HasPrefix(s, p.lits[0]) {
		return nil, false
	}
	last := p.lits[len(p.lits)-1]
	if !strings.HasSuffix(s, last) {
		return nil, false
	}
	s = s[len(p.lits[0]) : len(s)-len(last)]
	vals := make([]string, 0, len(p.names))
	for _, lit := range p.lits[1 : len(p.lits)-1] {
		i := strings.Index(s, lit)
		if i <= 0 {
			return nil, false
		}
		vals = append(vals, s[:i])
		s = s[i+len(lit):]
	}
	if s == "" {
		return nil, false
	}
	return append(vals, s), true
}

// ServerText translates a message of the Go code. Anything it does not know
// (error texts of other programs, user input) comes back unchanged.
func ServerText(lang, text string) string {
	if lang == ServerSource || text == "" || !Default.Has(lang) {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		core := strings.TrimSpace(l)
		if core == "" {
			continue
		}
		if t, ok := serverLine(lang, core, 0); ok {
			at := strings.Index(l, core)
			lines[i] = l[:at] + t + l[at+len(core):]
		}
	}
	return strings.Join(lines, "\n")
}

// joints are what the code puts between two messages.
var joints = []string{"; ", " – ", ": ", " · ", ", "}

func serverLine(lang, s string, depth int) (string, bool) {
	ix := serverTexts()
	if key, ok := ix.exact[s]; ok {
		return T(lang, key, nil), true
	}
	if depth > 4 {
		return s, false
	}
	if t, ok := ix.byPattern(lang, s, depth, ix.patterns); ok {
		return t, true
	}
	for _, sep := range joints {
		a, b, ok := strings.Cut(s, sep)
		if !ok || a == "" || b == "" {
			continue
		}
		ta, oka := serverLine(lang, a, depth+1)
		tb, okb := serverLine(lang, b, depth+1)
		if oka || okb {
			return ta + sep + tb, true
		}
	}
	return s, false
}

func (ix *serverIndex) byPattern(lang, s string, depth int, patterns []serverPattern) (string, bool) {
	for i := range patterns {
		p := &patterns[i]
		vals, ok := p.match(s)
		if !ok {
			continue
		}
		params := map[string]any{}
		for j, v := range vals {
			core := strings.TrimSpace(v)
			if t, ok := serverLine(lang, core, depth+1); ok {
				v = strings.Replace(v, core, t, 1)
			}
			params[p.names[j]] = v
		}
		return T(lang, p.key, params), true
	}
	return s, false
}

// ServerJSON translates the strings (and lists of strings) under the wanted
// keys (parent is the key of the object around them) and leaves every other byte alone.
func ServerJSON(lang string, data []byte, wanted func(parent, key string) bool) []byte {
	if lang == ServerSource || !Default.Has(lang) {
		return data
	}
	type level struct {
		list   bool
		parent string
		key    string
	}
	var stack []level
	out := make([]byte, 0, len(data)+len(data)/16)
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case '{', '[':
			var l level
			if n := len(stack); n > 0 {
				// A list belongs to its key, the objects in it too.
				l.parent = stack[n-1].key
				if c == '[' {
					l.key, l.parent = stack[n-1].key, stack[n-1].parent
				}
			}
			l.list = c == '['
			stack = append(stack, l)
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case '"':
			end := i + 1
			for end < len(data) && data[end] != '"' {
				if data[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(data) {
				return append(out, data[i:]...)
			}
			raw := data[i : end+1]
			i = end
			next := end + 1
			for next < len(data) && (data[next] == ' ' || data[next] == '\n') {
				next++
			}
			top := len(stack) - 1
			if top >= 0 && !stack[top].list && next < len(data) && data[next] == ':' {
				stack[top].key = string(raw[1 : len(raw)-1])
			} else if top >= 0 && stack[top].key != "" && wanted(stack[top].parent, stack[top].key) {
				raw = translateString(lang, raw)
			}
			out = append(out, raw...)
			continue
		}
		out = append(out, data[i])
	}
	return out
}

func translateString(lang string, raw []byte) []byte {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return raw
	}
	t := ServerText(lang, s)
	if t == s {
		return raw
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(t) != nil {
		return raw
	}
	return []byte(strings.TrimSuffix(b.String(), "\n"))
}

// TerminalWriter translates what the command line prints, line by line.
func TerminalWriter(lang string, w io.Writer) io.Writer {
	if lang == ServerSource {
		return w
	}
	return terminalWriter{lang, w}
}

type terminalWriter struct {
	lang string
	w    io.Writer
}

func (t terminalWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(t.w, TerminalText(t.lang, string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Unwrap returns the writer below, for terminal detection.
func (t terminalWriter) Unwrap() io.Writer { return t.w }

// reGap splits a line into the parts that are messages of their own: colour
// codes, columns, list markers.
var (
	reGap    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]| {2,}|\t`)
	reMarker = regexp.MustCompile(`^(?:[|!✔✖✗•●○→↑↓=\-]+ |\[[\d/ ]+\] |\d+\) )+`)
)

// TerminalText is ServerText for printed lines with colours, columns and
// list markers. JSON output stays as it is.
func TerminalText(lang, text string) string {
	if lang == ServerSource {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		core := strings.TrimSpace(l)
		if core == "" || strings.HasPrefix(core, `"`) || strings.HasPrefix(core, "{") {
			continue
		}
		// Texts that are laid out in columns themselves come first, then
		// the parts of the line on their own.
		ix := serverTexts()
		if key, ok := ix.exact[core]; ok {
			lines[i] = strings.Replace(l, core, T(lang, key, nil), 1)
			continue
		}
		if t, ok := ix.byPattern(lang, core, 0, ix.columns); ok {
			lines[i] = strings.Replace(l, core, t, 1)
			continue
		}
		var b strings.Builder
		at := 0
		part := func(s string) {
			mark := reMarker.FindString(s)
			b.WriteString(mark)
			b.WriteString(ServerText(lang, s[len(mark):]))
		}
		for _, loc := range reGap.FindAllStringIndex(l, -1) {
			part(l[at:loc[0]])
			b.WriteString(l[loc[0]:loc[1]])
			at = loc[1]
		}
		part(l[at:])
		lines[i] = b.String()
	}
	return strings.Join(lines, "\n")
}
