package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

func (s *Server) handleAgentGet(w http.ResponseWriter, r *http.Request) {
	cfg := s.loadAgentConfig()
	tools := make([]map[string]any, 0, len(mcpTools))
	for _, t := range mcpTools {
		tools = append(tools, map[string]any{"name": t.Name, "risk": riskOf(t, nil), "description": t.Description})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": cfg, "aiConfigured": s.loadAIConfig().Configured(), "usage": s.agentUsageNow(time.Now(), ""),
		"tools": tools, "events": agentEventKinds,
	})
}

// refuseAgent: the agent never changes its own settings (F2), whatever
// path it finds.
func refuseAgent(w http.ResponseWriter, r *http.Request) bool {
	if sess, _ := r.Context().Value(sessionCtxKey).(Session); sess.Agent {
		writeErr(w, http.StatusForbidden, "agent_forbidden", "Der Agent darf seine eigenen Einstellungen nicht ändern")
		return true
	}
	return false
}

func (s *Server) handleAgentSave(w http.ResponseWriter, r *http.Request) {
	if refuseAgent(w, r) {
		return
	}
	var in agentConfig
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.defaults()
	if p := in.validate(); len(p) > 0 {
		writeErr(w, http.StatusBadRequest, "invalid", strings.Join(p, " · "), p...)
		return
	}
	in.Stopped = s.loadAgentConfig().Stopped // only the stop endpoint changes it
	if err := s.saveAgentConfig(in); err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	s.handleAgentGet(w, r)
}

func (s *Server) handleAgentRun(w http.ResponseWriter, r *http.Request) {
	if refuseAgent(w, r) {
		return
	}
	var in struct {
		Task string `json:"task"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	in.Task = strings.TrimSpace(in.Task)
	if in.Task == "" {
		in.Task = "Prüfe den Zustand von caddyEvolved und berichte."
	}
	if len([]rune(in.Task)) > 2000 {
		writeErr(w, http.StatusBadRequest, "invalid", "Auftrag: höchstens 2000 Zeichen")
		return
	}
	id, err := s.startAgentRun("manual", in.Task)
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, errAgentBudget) {
			status = http.StatusTooManyRequests
		}
		writeErr(w, status, "agent", errText(err))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"run": id})
}

// handleAgentStop is the emergency stop: true stops running and planned
// runs at once, false releases it again.
func (s *Server) handleAgentStop(w http.ResponseWriter, r *http.Request) {
	if refuseAgent(w, r) {
		return
	}
	var in struct {
		Stopped bool `json:"stopped"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", errText(err))
		return
	}
	stopped, err := s.setAgentStopped(in.Stopped)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "write", errText(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": in.Stopped, "cancelled": stopped})
}

// setAgentStopped stores the emergency stop and ends running runs.
func (s *Server) setAgentStopped(on bool) (int, error) {
	cfg := s.loadAgentConfig()
	cfg.Stopped = on
	if err := s.saveAgentConfig(cfg); err != nil {
		return 0, err
	}
	stopped := 0
	if on {
		st := s.agentStateOf()
		st.mu.Lock()
		for _, cancel := range st.running {
			cancel()
			stopped++
		}
		st.mu.Unlock()
	}
	return stopped, nil
}

func (s *Server) handleAgentRuns(w http.ResponseWriter, r *http.Request) {
	runs := s.listRuns()
	if len(runs) > 100 {
		runs = runs[:100]
	}
	for i := range runs {
		if c, err := s.AIChats.Get(runs[i].Chat); err == nil {
			runs[i].Pending = c.Pending()
		}
		runs[i].Report = clipRunes(runs[i].Report, 400)
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleAgentRunGet(w http.ResponseWriter, r *http.Request) {
	run, err := s.loadRun(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "Lauf nicht gefunden")
		return
	}
	if c, err := s.AIChats.Get(run.Chat); err == nil {
		run.Pending = c.Pending()
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run})
}

// agentDue debounces: one start per key and window.
func (s *Server) agentDue(key string, window time.Duration, now time.Time) bool {
	st := s.agentStateOf()
	st.mu.Lock()
	defer st.mu.Unlock()
	if last, ok := st.lastSent[key]; ok && now.Sub(last) < window {
		return false
	}
	st.lastSent[key] = now
	return true
}

// agentEvent starts a run for a problem the operator chose (F4); the same
// event starts at most one run per hour.
func (s *Server) agentEvent(kind, subject string, ok bool, summary, detail string) {
	if ok {
		return
	}
	cfg := s.loadAgentConfig()
	if !cfg.Enabled || cfg.Stopped || !slices.Contains(cfg.Events, kind) {
		return
	}
	if !s.agentDue("event|"+kind+"|"+subject, time.Hour, time.Now()) {
		return
	}
	task := summary
	if detail != "" {
		task += "\n" + detail
	}
	_, _ = s.startAgentRun("event:"+kind, clipRunes(task, 2000))
}

// agentLoop starts the scheduled rounds.
func (s *Server) agentLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.agentSchedule(now)
		}
	}
}

func (s *Server) agentSchedule(now time.Time) {
	cfg := s.loadAgentConfig()
	if !cfg.Enabled || cfg.Stopped || cfg.DailyAt == "" || now.Format("15:04") != cfg.DailyAt {
		return
	}
	if !s.agentDue("schedule|"+now.Format("2006-01-02"), 23*time.Hour, now) {
		return
	}
	trigger := "schedule"
	if cfg.WeeklyReport && now.Weekday() == time.Monday {
		trigger = "weekly"
	}
	_, _ = s.startAgentRun(trigger, "")
}
