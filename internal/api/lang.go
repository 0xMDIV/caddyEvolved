package api

import (
	"net/http"
	"os"
	"strings"

	"caddyevolved/i18n"
)

// langWriter carries the language of the request to where the answer is
// written (writeJSON, the event stream).
type langWriter struct {
	http.ResponseWriter
	lang string
	path string
}

func (w *langWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *langWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// fallbackLanguage answers requests that name no language when the server
// has no preference either; the tests set it to the language of the code.
var fallbackLanguage = i18n.Source

func (s *Server) withLanguage(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	lang := fallbackLanguage
	if r.Header.Get("X-CaddyEvolved-Lang") != "" || r.Header.Get("Accept-Language") != "" || fallbackLanguage == i18n.Source {
		lang = s.requestLanguage(r)
	}
	return &langWriter{w, lang, r.URL.Path}
}

func langOf(w http.ResponseWriter) *langWriter {
	for {
		if l, ok := w.(*langWriter); ok {
			return l
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
}

// outgoing translates a text for receivers without a language of their own
// (ntfy, webhooks) into the default language of the server.
func (s *Server) outgoing(text string) string {
	lang := fallbackLanguage
	if _, err := os.Stat(s.uiPrefsFile()); err == nil {
		lang = s.loadUIPrefs().DefaultLanguage
	}
	return i18n.ServerText(lang, text)
}

// ownText lists the fields that only ever hold texts of the program.
var ownText = map[string]bool{
	"error": true, "errors": true, "detail": true, "details": true, "hint": true, "warning": true, "warnings": true,
	"problem": true, "problems": true, "summary": true, "reason": true, "why": true, "help": true, "licenseRisk": true,
	"license": true, "desc": true, "Desc": true, "msg": true, "step": true, "actor": true,
}

// sharedText lists fields that hold texts of the program in some answers
// and what the user typed in others (title of a status page, name of a
// site, note of a guest link). User text must never be translated: the UI
// would save the translation back.
var sharedText = map[string]func(path, parent string) bool{
	"title": func(path, _ string) bool {
		return under(path, "/api/score", "/api/install", "/api/alerts") || strings.HasPrefix(path, "/api/sites/") && (strings.HasSuffix(path, "/test") || strings.Contains(path, "/score"))
	},
	"label": func(path, parent string) bool {
		return under(path, "/api/plugins", "/api/analytics", "/api/proxies", "/api/nav", "/api/ai") || parent == "wafGroups"
	},
	"Label": func(path, _ string) bool { return under(path, "/api/logging") },
	"name": func(path, parent string) bool {
		return under(path, "/api/plugins", "/api/proxies", "/api/crowdsec", "/api/update") || path == "/api/firewall" && parent == "lists"
	},
	"rules":   func(path, _ string) bool { return under(path, "/api/protect") },
	"note":    func(path, _ string) bool { return under(path, "/api/plugins", "/api/agent") },
	"message": func(path, _ string) bool { return under(path, "/api/events") },
	"line":    func(path, _ string) bool { return under(path, "/api/events") },
}

func under(path string, prefixes ...string) bool {
	for _, p := range prefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func translatable(path string, failed bool) func(parent, key string) bool {
	return func(parent, key string) bool {
		if ownText[key] || failed && key == "message" {
			return true
		}
		shared := sharedText[key]
		return shared != nil && shared(path, parent)
	}
}

// localize translates an encoded answer into the language of the request.
func localize(w http.ResponseWriter, data []byte, failed bool) []byte {
	l := langOf(w)
	if l == nil {
		return data
	}
	return i18n.ServerJSON(l.lang, data, translatable(l.path, failed))
}
