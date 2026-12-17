package server

import (
	"net/http"
	"strings"
)

// securityEmergencyStop freezes tool calls, pauses tasks, revokes sessions and
// disables feed sources. Existing sessions cannot authorize a recovery.
// The response reports counts only; the caller's token is revoked as well.
func (s *Server) securityEmergencyStop(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid emergency stop request")
		return
	}
	if reason := strings.TrimSpace(in.Reason); reason == "" || len(reason) > 256 {
		writeErr(w, http.StatusBadRequest, "emergency stop requires a bounded reason")
		return
	}
	revoked, disabled, err := s.m.pg.EmergencyStopRuntime(actor.User.ID, actor.User.Username, in.Reason)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "emergency stop could not be persisted")
		return
	}
	paused := 0
	if s.engine != nil {
		s.m.mu.Lock()
		ids := make([]string, 0, len(s.m.tasks))
		for _, task := range s.m.tasks {
			if isTerminalStatus(task.Status) {
				continue
			}
			task.Paused = true
			ids = append(ids, task.ID)
		}
		s.m.mu.Unlock()
		for _, id := range ids {
			s.engine.Pause(id)
		}
		paused = len(ids)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": revoked, "disabled_sources": disabled, "paused_tasks": paused})
}

// securityEmergencyStatus exposes the durable stop state without disclosing
// account or task details. A read failure must not be reported as "not stopped".
func (s *Server) securityEmergencyStatus(w http.ResponseWriter, r *http.Request) {
	stopped, err := s.m.pg.EmergencyStopped(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "emergency stop state unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": stopped})
}

// securityEmergencyResume clears only the tool-call freeze. Explicit operator
// action is still required to resume each paused task or re-enable each feed.
func (s *Server) securityEmergencyResume(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid emergency recovery request")
		return
	}
	if reason := strings.TrimSpace(in.Reason); reason == "" || len(reason) > 256 {
		writeErr(w, http.StatusBadRequest, "emergency recovery requires a bounded reason")
		return
	}
	if err := s.m.pg.ResumeEmergencyRuntime(actor.User.ID, actor.User.Username, in.Reason); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "emergency recovery could not be persisted")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stopped": false})
}
