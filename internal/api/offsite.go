package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"caddyevolved/internal/backup"
	"caddyevolved/internal/buildinfo"
	"caddyevolved/internal/events"
	"caddyevolved/internal/offsite"
)

// Copies of the backup in other places (I7). Like the backups themselves
// this is for logged-in admins only.

type offsiteConfig struct {
	// Name tells several instances in one place apart.
	Name       string           `json:"name"`
	Hours      int              `json:"hours"`
	Certs      bool             `json:"certs"`
	Passphrase string           `json:"passphrase,omitempty"`
	Targets    []offsite.Target `json:"targets"`
}

// offsiteState is what happened last at a target.
type offsiteState struct {
	Tried  time.Time `json:"tried,omitzero"`
	OK     time.Time `json:"ok,omitzero"`
	Error  string    `json:"error,omitempty"`
	Digest string    `json:"digest,omitempty"`
}

var reInstance = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

func (s *Server) offsiteFile() string { return filepath.Join(s.Paths.Etc, "backup-targets.json") }
func (s *Server) offsiteStateFile() string {
	return filepath.Join(s.Paths.StateDir, "backup-targets-state.json")
}

func (s *Server) offsiteEnv() offsite.Env {
	return offsite.Env{KeyFile: filepath.Join(s.Paths.Etc, "backup_ssh_key"), WorkDir: filepath.Join(s.Paths.StateDir, "backup-git")}
}

func (s *Server) loadOffsite() offsiteConfig {
	c := offsiteConfig{Hours: 24}
	if data, err := os.ReadFile(s.offsiteFile()); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	if c.Name == "" {
		host, _ := os.Hostname()
		c.Name = strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(host), "-"), "-")
		if c.Name = c.Name[:min(len(c.Name), 40)]; c.Name == "" {
			c.Name = "server"
		}
	}
	return c
}

func (s *Server) loadOffsiteState() map[string]offsiteState {
	out := map[string]offsiteState{}
	if data, err := os.ReadFile(s.offsiteStateFile()); err == nil {
		_ = json.Unmarshal(data, &out)
	}
	return out
}

func writeFileAtomic(file string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

func (s *Server) handleOffsite(w http.ResponseWriter, r *http.Request) {
	if tokenAdmin(w, r) {
		s.writeOffsite(w)
	}
}

func (s *Server) writeOffsite(w http.ResponseWriter) {
	c := s.loadOffsite()
	type view struct {
		offsite.Target
		HasSecret bool         `json:"hasSecret"`
		State     offsiteState `json:"state"`
	}
	state := s.loadOffsiteState()
	targets := []view{}
	for _, t := range c.Targets {
		v := view{Target: t, HasSecret: t.Secret != "", State: state[t.ID]}
		v.Secret = ""
		targets = append(targets, v)
	}
	key, _ := offsite.PublicKey(s.offsiteEnv().KeyFile) // without a key SFTP still has passwords
	writeJSON(w, http.StatusOK, map[string]any{"name": c.Name, "hours": c.Hours, "certs": c.Certs, "hasPassphrase": c.Passphrase != "", "targets": targets, "publicKey": key})
}

// keepSecret fills in the stored secret if t still points to the same place.
func (c offsiteConfig) keepSecret(t *offsite.Target) {
	for _, old := range c.Targets {
		if t.Secret == "" && old.ID == t.ID && old.Kind == t.Kind && old.URL == t.URL && old.User == t.User {
			t.Secret = old.Secret
		}
	}
}

func (s *Server) handleOffsiteSave(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in offsiteConfig
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	s.offsiteMu.Lock()
	defer s.offsiteMu.Unlock()
	old := s.loadOffsite()
	if in.Passphrase == "" {
		in.Passphrase = old.Passphrase
	}
	bad := func(msg string) { writeErr(w, http.StatusBadRequest, "bad_settings", msg) }
	switch {
	case !reInstance.MatchString(in.Name):
		bad("Name der Instanz: nur a-z, 0-9 und Bindestrich")
		return
	case in.Hours < 1 || in.Hours > 720:
		bad("Abstand: 1 bis 720 Stunden")
		return
	case len(in.Targets) > 10:
		bad("Höchstens 10 Ziele")
		return
	case len(in.Targets) > 0 && len(in.Passphrase) < 12:
		bad("Passwort der Kopien: mindestens 12 Zeichen")
		return
	}
	seen := map[string]bool{}
	for i := range in.Targets {
		t := &in.Targets[i]
		t.Normalize()
		old.keepSecret(t)
		if err := t.Validate(); err != nil {
			bad(t.ID + ": " + errText(err))
			return
		}
		if seen[t.ID] {
			bad("Bezeichnung " + t.ID + " gibt es doppelt")
			return
		}
		seen[t.ID] = true
		if t.Kind == offsite.Folder && !slices.ContainsFunc(old.Targets, func(o offsite.Target) bool { return o.Kind == t.Kind && o.Path == t.Path }) {
			// The check marks the folder, so that a missing mount shows later.
			st, _ := offsite.Open(*t, s.offsiteEnv())
			if err := offsite.Check(r.Context(), st); err != nil {
				bad(t.ID + ": " + errText(err))
				return
			}
		}
	}
	if err := writeFileAtomic(s.offsiteFile(), in); err != nil {
		s.fail(w, r, err, 0)
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: true, Summary: fmt.Sprintf("Externe Backup-Ziele gespeichert (%d)", len(in.Targets))})
	s.writeOffsite(w)
}

func (s *Server) handleOffsiteTest(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Target offsite.Target `json:"target"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.Target.Normalize()
	s.loadOffsite().keepSecret(&in.Target)
	err := in.Target.Validate()
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		var st offsite.Store
		if st, err = offsite.Open(in.Target, s.offsiteEnv()); err == nil {
			err = offsite.Check(ctx, st)
		}
	}
	var unknown *offsite.UnknownHostKey
	if errors.As(err, &unknown) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "hostKey": unknown.Key, "fingerprint": unknown.Fingerprint})
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "offsite_failed", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOffsiteRun(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	if len(s.loadOffsite().Targets) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_settings", "Noch kein Ziel eingerichtet")
		return
	}
	if err := s.runOffsite(r.Context(), true); err != nil {
		writeErr(w, http.StatusBadGateway, "offsite_failed", errText(err))
		return
	}
	s.writeOffsite(w)
}

// runOffsite copies to every target that is due, or to all with force.
func (s *Server) runOffsite(ctx context.Context, force bool) error {
	s.offsiteMu.Lock()
	defer s.offsiteMu.Unlock()
	c := s.loadOffsite()
	state := s.loadOffsiteState()
	now := time.Now()
	var due []offsite.Target
	for _, t := range c.Targets {
		st := state[t.ID]
		wait := time.Duration(c.Hours) * time.Hour
		if force || now.Sub(st.OK) >= wait-5*time.Minute && now.Sub(st.Tried) >= min(time.Hour, wait) {
			due = append(due, t)
		}
	}
	if len(due) == 0 {
		return nil
	}
	if len(c.Passphrase) < 12 {
		err := errors.New("Passwort der Kopien fehlt")
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: false, Summary: "Externes Backup", Error: errText(err)})
		s.raiseAlarm(AlarmBackup, "archive", false, "Externes Backup fehlgeschlagen", errText(err))
		return err
	}
	var buf bytes.Buffer
	m, err := backup.Create(s.Paths, &buf, backup.Options{Certs: c.Certs, Passphrase: c.Passphrase, Version: buildinfo.Version, Reason: "extern"})
	if err != nil {
		s.raiseAlarm(AlarmBackup, "archive", false, "Externes Backup fehlgeschlagen", errText(err))
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: false, Summary: "Externes Backup", Error: errText(err)})
		return err
	}
	cp := offsite.Copy{Name: offsite.FileName(c.Name, m.CreatedAt), Data: buf.Bytes(), Plain: backup.Plain(s.Paths),
		Message: fmt.Sprintf("%s: Konfiguration mit %d Sites", c.Name, m.Sites)}
	var errs []error
	for _, t := range due {
		st := state[t.ID]
		st.Tried = now.UTC()
		var err error
		if t.Kind != offsite.Git || force || st.Digest != m.Digest { // git: nothing new, no commit
			err = s.copyTo(ctx, t, c.Name, cp)
		}
		if err == nil {
			st.OK, st.Error, st.Digest = now.UTC(), "", m.Digest
		} else {
			st.Error = errText(err)
			errs = append(errs, fmt.Errorf("%s: %w", t.ID, err))
		}
		state[t.ID] = st
		s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: err == nil, Summary: "Kopie des Backups nach " + t.ID, Error: errText(err)})
		s.raiseAlarm(AlarmBackup, t.ID, err == nil, map[bool]string{true: "Kopie des Backups nach " + t.ID + " klappt wieder", false: "Kopie des Backups nach " + t.ID + " fehlgeschlagen"}[err == nil], errText(err))
	}
	for id := range state {
		if !slices.ContainsFunc(c.Targets, func(t offsite.Target) bool { return t.ID == id }) {
			delete(state, id)
		}
	}
	if err := writeFileAtomic(s.offsiteStateFile(), state); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *Server) copyTo(ctx context.Context, t offsite.Target, instance string, c offsite.Copy) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	st, err := offsite.Open(t, s.offsiteEnv())
	if err != nil {
		return err
	}
	if err := st.Put(ctx, c); err != nil {
		return err
	}
	return offsite.Prune(ctx, st, instance, t.Keep)
}

func (s *Server) offsiteLoop(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = s.runOffsite(ctx, false) // recorded per target
		}
	}
}

// offsiteStore opens the target in the path.
func (s *Server) offsiteStore(w http.ResponseWriter, r *http.Request) offsite.Store {
	for _, t := range s.loadOffsite().Targets {
		if t.ID == r.PathValue("id") {
			if st, err := offsite.Open(t, s.offsiteEnv()); err == nil {
				return st
			}
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "Dieses Ziel gibt es nicht")
	return nil
}

func (s *Server) handleOffsiteFiles(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	s.offsiteMu.Lock() // git works in one directory
	defer s.offsiteMu.Unlock()
	st := s.offsiteStore(w, r)
	if st == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	list, err := st.List(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "offsite_failed", errText(err))
		return
	}
	if list == nil {
		list = []offsite.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": list})
}

// handleOffsiteFetch puts a copy among the stored backups; from there it is
// checked and restored like any other.
func (s *Server) handleOffsiteFetch(w http.ResponseWriter, r *http.Request) {
	if !tokenAdmin(w, r) {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil || !offsite.ValidCopy(in.Name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "Name der Kopie ungültig")
		return
	}
	s.offsiteMu.Lock()
	defer s.offsiteMu.Unlock()
	st := s.offsiteStore(w, r)
	if st == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	data, err := st.Get(ctx, in.Name)
	if err == nil && !backup.IsEncrypted(data) {
		err = errors.New("die Datei ist keine verschlüsselte caddyEvolved-Sicherung")
	}
	if err == nil {
		err = s.backupStore().Save(in.Name, data)
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "offsite_failed", errText(err))
		return
	}
	s.Events.Record(events.Event{Kind: events.KindConfig, Step: "backup", OK: true, Summary: "Kopie " + in.Name + " von " + r.PathValue("id") + " geholt"})
	writeJSON(w, http.StatusOK, map[string]any{"name": in.Name})
}
