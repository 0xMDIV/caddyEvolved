package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/events"
)

// Passkeys (internal/auth/passkey.go). Managing them needs a browser login
// plus password and code; logging in with one is public like /api/login.

// reauth asks for password and second factor again and answers a refusal.
func (s *Server) reauth(w http.ResponseWriter, r *http.Request, password, code string) bool {
	return s.reauthDone(w, r, s.Auth.Reauth(password, strings.TrimSpace(code)))
}

// reauthDone answers a refused confirmation.
func (s *Server) reauthDone(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return true
	}
	kind := "bad_code"
	switch {
	case errors.Is(err, auth.ErrBadPassword):
		kind = "bad_password"
	case errors.Is(err, auth.ErrTooManyAttempts):
		kind = "locked"
	case !errors.Is(err, auth.ErrTOTPNeeded) && !errors.Is(err, auth.ErrTOTPWrong):
		s.fail(w, r, err, 0)
		return false
	}
	if kind != "locked" {
		s.Events.Record(events.Event{Kind: events.KindAuth, Step: "reauth", OK: false, Summary: "Änderung an der Anmeldung abgelehnt", Error: errText(err), Meta: map[string]any{"remote": clientIP(r)}})
	}
	writeErr(w, http.StatusForbidden, kind, errText(err))
	return false
}

func passkeyFailed(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, auth.ErrNoPasskey) {
		status = http.StatusNotFound
	}
	writeErr(w, status, "passkey", errText(err))
}

func (s *Server) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		Host     string    `json:"host"`
		Created  time.Time `json:"created"`
		LastUsed time.Time `json:"lastUsed,omitzero"`
	}
	host, err := auth.PasskeyHost(r.Host)
	out := []row{}
	for _, p := range s.Auth.ListPasskeys() {
		out = append(out, row{p.ID, p.Name, p.Host, p.Created, p.LastUsed})
	}
	// host is empty on an IP address, where browsers know no passkeys.
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out, "host": host, "possible": err == nil, "totp": s.Auth.TOTPEnabled()})
}

func (s *Server) handlePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if _, err := auth.PasskeyHost(r.Host); err != nil {
		passkeyFailed(w, err)
		return
	}
	if !s.reauth(w, r, in.Password, in.Code) {
		return
	}
	id, opts, err := s.Auth.BeginPasskey(r.Host)
	if err != nil {
		passkeyFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "options": opts})
}

func (s *Server) handlePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID     string          `json:"id"`
		Name   string          `json:"name"`
		Answer json.RawMessage `json:"answer"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	p, err := s.Auth.FinishPasskey(in.ID, in.Name, in.Answer)
	if err != nil {
		passkeyFailed(w, err)
		return
	}
	s.Events.Record(events.Event{Kind: events.KindAuth, Step: "passkey", OK: true, Summary: "Passkey eingerichtet: " + p.Name, Meta: map[string]any{"remote": clientIP(r), "host": p.Host}})
	writeJSON(w, http.StatusCreated, map[string]any{"id": p.ID, "name": p.Name})
}

func (s *Server) handlePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if !s.reauth(w, r, in.Password, in.Code) {
		return
	}
	if !s.Auth.RemovePasskey(r.PathValue("id")) {
		writeErr(w, http.StatusNotFound, "not_found", "Passkey nicht gefunden")
		return
	}
	s.Events.Record(events.Event{Kind: events.KindAuth, Step: "passkey", OK: true, Summary: "Passkey entfernt", Meta: map[string]any{"remote": clientIP(r)}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	id, opts, err := s.Auth.BeginPasskeyLogin(r.Host)
	if err != nil {
		passkeyFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "options": opts})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID             string          `json:"id"`
		Answer         json.RawMessage `json:"answer"`
		KeepMeLoggedIn bool            `json:"keepMeLoggedIn"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	sess, p, err := s.Auth.FinishPasskeyLogin(in.ID, in.Answer, r.UserAgent(), clientIP(r), loginTTL(in.KeepMeLoggedIn))
	if err != nil {
		s.loginFailed(w, r, err)
		return
	}
	s.loggedIn(w, r, sess, map[string]any{"passkey": p.Name})
}

// qrCode is text as a QR code: the side in modules and the black ones as an
// SVG path, so the secret stays out of image URLs and caches.
func qrCode(text string) (map[string]any, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; x++ {
			from := x
			for x < c.Size && c.Black(x, y) {
				x++
			}
			if x > from {
				fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", from, y, x-from, x-from)
			}
		}
	}
	return map[string]any{"size": c.Size, "path": b.String()}, nil
}
