package server

import "net/http"

// securityEmergencyStop revokes all sessions and disables feed sources.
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
	revoked, disabled, err := s.m.pg.EmergencyStopRuntime(actor.User.ID, actor.User.Username, in.Reason)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "emergency stop requires a bounded reason")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": revoked, "disabled_sources": disabled})
}
