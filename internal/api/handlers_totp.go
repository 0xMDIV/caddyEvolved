package api

import (
	"errors"
	"net/http"
	"os"

	"caddyevolved/internal/auth"
	"caddyevolved/internal/events"
)

// Two-factor login (G3). Only a signed-in user (no API token, not the
// agent) manages it, and every step needs the password or a code.

func (s *Server) handleTOTPGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.Auth.TOTPEnabled(), "recoveryLeft": s.Auth.RecoveryLeft()})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if !s.Auth.Check(in.Password) {
		writeErr(w, http.StatusForbidden, "bad_password", "Passwort falsch")
		return
	}
	host, _ := os.Hostname()
	secret, uri, err := s.Auth.BeginTOTP("caddyEvolved", "admin@"+host)
	if err != nil {
		s.fail(w, r, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "uri": uri})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	codes, err := s.Auth.ConfirmTOTP(in.Code)
	switch {
	case errors.Is(err, auth.ErrTOTPWrong), errors.Is(err, auth.ErrNoPending):
		writeErr(w, http.StatusBadRequest, "bad_code", errText(err))
		return
	case err != nil:
		s.fail(w, r, err, 0)
		return
	}
	s.Events.Record(events.Event{Kind: events.KindAuth, Step: "totp", OK: true, Summary: "Zwei-Faktor-Anmeldung eingeschaltet", Meta: map[string]any{"remote": clientIP(r)}})
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "recoveryCodes": codes})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	if !s.Auth.Check(in.Password) {
		writeErr(w, http.StatusForbidden, "bad_password", "Passwort falsch")
		return
	}
	if err := s.Auth.CheckSecond(in.Code); err != nil {
		writeErr(w, http.StatusForbidden, "bad_code", errText(err))
		return
	}
	if err := s.Auth.DisableTOTP(); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	s.Events.Record(events.Event{Kind: events.KindAuth, Step: "totp", OK: true, Summary: "Zwei-Faktor-Anmeldung ausgeschaltet", Meta: map[string]any{"remote": clientIP(r)}})
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}
