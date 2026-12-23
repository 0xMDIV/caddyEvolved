package api

import (
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"caddyevolved/i18n"
	"caddyevolved/internal/events"
	"caddyevolved/internal/sitelogin"
	"caddyevolved/internal/sites"
)

// Login page for sites whose access list asks for a second factor
// (internal/sitelogin, rendered by sites.renderTwoFactor).

func (s *Server) siteLogins() (*sitelogin.Store, error) {
	s.siteLoginMu.Lock()
	defer s.siteLoginMu.Unlock()
	if s.siteLogin == nil {
		st, err := sitelogin.Open(filepath.Join(s.Paths.Etc, "site-logins.json"))
		if err != nil {
			return nil, err
		}
		s.siteLogin = st
	}
	return s.siteLogin, nil
}

// siteLoginKey is empty when the file cannot be read; such sites are closed.
func (s *Server) siteLoginKey() string {
	st, err := s.siteLogins()
	if err != nil {
		s.Events.Record(events.Event{Kind: events.KindAuth, Step: "site-login", Summary: "Site-Anmeldungen nicht lesbar, jede Site mit Code-Abfrage bleibt gesperrt", Error: errText(err)})
		return ""
	}
	return st.Key
}

// siteLoginRequest admits only questions from caddy's own configuration.
func (s *Server) siteLoginRequest(w http.ResponseWriter, r *http.Request) (st *sitelogin.Store, site, list string, users []sitelogin.User, ok bool) {
	q := r.URL.Query()
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	st, err := s.siteLogins()
	if err != nil || ip == nil || !(ip.IsLoopback() || host == s.Bind) || !st.ValidKey(q.Get("k")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	site, list = q.Get("site"), q.Get("list")
	lists, err := s.Sites.ListACL()
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, a := range lists {
		if a.ID == list && a.TwoFactor {
			for _, u := range a.Users {
				users = append(users, sitelogin.User{Name: u.Username, Hash: u.Hash})
			}
		}
	}
	return st, site, list, users, true
}

func siteToken(r *http.Request) string {
	if c, err := r.Cookie(sites.SiteCookie); err == nil {
		return c.Value
	}
	return ""
}

// handleSiteAuth is caddy's forward_auth target: 200 lets the request
// through, a browser is sent to the login page.
func (s *Server) handleSiteAuth(w http.ResponseWriter, r *http.Request) {
	st, site, list, users, ok := s.siteLoginRequest(w, r)
	if !ok {
		return
	}
	if _, in := st.Session(siteToken(r), site, list, users); in {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	m := r.Header.Get("X-Forwarded-Method")
	if (m == http.MethodGet || m == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Location", sites.LoginPath+"?next="+url.QueryEscape(r.Header.Get("X-Forwarded-Uri")))
		w.WriteHeader(http.StatusFound)
		return
	}
	http.Error(w, "login required", http.StatusUnauthorized)
}

// localPath keeps the way back on this site.
func localPath(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.Host != "" || u.Scheme != "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") || u.Path == sites.LoginPath {
		return "/"
	}
	return p
}

const siteLoginCSS = "main{width:min(22rem,100% - 4rem)}label{display:block;margin-top:1rem}input{box-sizing:border-box;width:100%;font:inherit;padding:.55rem .7rem;margin-top:.25rem;border:1px solid #8c959f;border-radius:.5rem;background:transparent;color:inherit}" +
	"button{font:inherit;padding:.6rem 1.2rem;border:0;border-radius:.5rem;background:#1f6feb;color:#fff;cursor:pointer;margin-top:1.25rem}svg{display:block;width:220px;max-width:100%;background:#fff;border-radius:.5rem;margin:1rem 0}code{overflow-wrap:anywhere}.err{color:#cf222e}@media(prefers-color-scheme:dark){.err{color:#ff7b72}}"

// handleSiteLogin shows the page and takes its two steps.
func (s *Server) handleSiteLogin(w http.ResponseWriter, r *http.Request) {
	st, site, list, users, ok := s.siteLoginRequest(w, r)
	if !ok {
		return
	}
	lang := i18n.Default.Match(r.Header.Get("Accept-Language"))
	t := func(key string, p map[string]any) string {
		return html.EscapeString(i18n.T(lang, "siteLoginPage."+key, p))
	}
	h := w.Header()
	h.Del("Strict-Transport-Security") // the site decides that
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	next := localPath(r.URL.Query().Get("next"))
	page := func(status int, title, problem, body string) {
		if problem != "" {
			problem = "<p class=err role=alert>" + problem + "</p>"
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "<!doctype html><html lang=%s><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=robots content=noindex><title>%s</title><style>%s%s</style><main><h1>%s</h1>%s<form method=post action='?next=%s'>%s</form></main></html>",
			lang, title, sites.PageCSS, siteLoginCSS, title, problem, url.QueryEscape(next), body)
	}
	password := func(status int, problem string) {
		page(status, t("title", nil), problem, "<label>"+t("user", nil)+"<input name=user autocomplete=username autocapitalize=none required autofocus></label><label>"+
			t("password", nil)+"<input name=password type=password autocomplete=current-password required></label><button>"+t("next", nil)+"</button>")
	}
	code := func(status int, c sitelogin.Challenge, problem string) {
		title, body := t("codeTitle", nil), "<p>"+t("codeText", nil)+"</p>"
		if c.Enroll {
			title = t("setupTitle", nil)
			q, err := qrCode(c.URI)
			if err != nil {
				password(http.StatusInternalServerError, t("expired", nil))
				return
			}
			body = fmt.Sprintf("<p>%s</p><svg role=img aria-label='%s' viewBox='-4 -4 %d %d' shape-rendering=crispEdges><path d='%s'/></svg><p>%s<br><code>%s</code></p>",
				t("setupText", nil), t("qr", nil), q["size"].(int)+8, q["size"].(int)+8, q["path"], t("secret", nil), html.EscapeString(c.Secret))
		}
		page(status, title, problem, body+"<input type=hidden name=step value='"+c.Token+"'><label>"+t("code", nil)+
			"<input name=code inputmode=numeric autocomplete=one-time-code required autofocus></label><button>"+t("login", nil)+"</button>")
	}
	cookie := func(value string, age int) {
		http.SetCookie(w, &http.Cookie{Name: sites.SiteCookie, Value: value, Path: "/", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.Header.Get("X-Forwarded-Proto") == "https"})
	}

	if r.Method != http.MethodPost {
		if user, in := st.Session(siteToken(r), site, list, users); in {
			page(http.StatusOK, t("title", nil), "", "<p>"+t("loggedIn", map[string]any{"name": user})+"</p><button name=logout value=1>"+t("logout", nil)+"</button>")
			return
		}
		password(http.StatusOK, "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if f := r.Header.Get("Sec-Fetch-Site"); r.ParseForm() != nil || f != "" && f != "same-origin" {
		password(http.StatusBadRequest, t("expired", nil))
		return
	}
	record := func(ok bool, user string, err error) {
		sum := "Anmeldung an " + site + ": " + user
		if !ok {
			sum = "Anmeldung an " + site + " fehlgeschlagen"
		}
		s.Events.Record(events.Event{Kind: events.KindAuth, Step: "site-login", OK: ok, Summary: sum, Error: errText(err), Meta: map[string]any{"site": site, "accessList": list, "remote": r.Header.Get("X-Cev-Client-Ip")}})
	}
	problem := func(err error) (int, string) {
		switch {
		case errors.Is(err, sitelogin.ErrWrong):
			return http.StatusUnauthorized, t("wrong", nil)
		case errors.Is(err, sitelogin.ErrCode):
			return http.StatusUnauthorized, t("wrongCode", nil)
		case errors.Is(err, sitelogin.ErrLocked):
			return http.StatusTooManyRequests, t("locked", nil)
		}
		return http.StatusBadRequest, t("expired", nil)
	}
	switch step := r.PostForm.Get("step"); {
	case r.PostForm.Get("logout") != "":
		if err := st.Logout(siteToken(r)); err != nil {
			password(http.StatusInternalServerError, t("expired", nil))
			return
		}
		cookie("", -1)
		password(http.StatusOK, "")
	case step == "":
		c, err := st.Password(site, list, strings.TrimSpace(r.PostForm.Get("user")), r.PostForm.Get("password"), r.Header.Get("X-Cev-Client-Ip"), users)
		if err != nil {
			record(false, "", err)
			password(problem(err))
			return
		}
		code(http.StatusOK, c, "")
	default:
		token, c, err := st.Code(step, site, list, r.PostForm.Get("code"))
		if err != nil {
			record(false, "", err)
			status, text := problem(err)
			if c.Token == "" {
				password(status, text)
				return
			}
			code(status, c, text)
			return
		}
		record(true, c.User, nil)
		cookie(token, int(sitelogin.SessionTTL.Seconds()))
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusSeeOther)
	}
}

// handleACLReset2FA forgets the app of one user (phone lost).
func (s *Server) handleACLReset2FA(w http.ResponseWriter, r *http.Request) {
	st, err := s.siteLogins()
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	list, user := r.PathValue("id"), r.PathValue("user")
	found, err := st.Reset(list, user)
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "Für diesen Benutzer ist keine App eingerichtet")
		return
	}
	s.Events.Record(events.Event{Kind: events.KindAuth, Step: "site-login", OK: true, Summary: "Authenticator-App von " + user + " zurückgesetzt", Meta: map[string]any{"accessList": list}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
