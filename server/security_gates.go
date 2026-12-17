package server

import (
	"errors"
	"net/http"
	"strings"

	"antifox/db"
)

// securityEvaluateReleaseGate records an advisory evaluation for a reviewed
// revision. It never issues a release or activates a policy.
func (s *Server) securityEvaluateReleaseGate(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	kind := "proposal"
	if strings.Contains(r.URL.Path, "/validation/plans/") {
		kind = "validation_plan"
	}
	gate, err := s.m.pg.EvaluateSecurityReleaseGate(kind, id, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecurityGateSubject) {
		writeErr(w, http.StatusNotFound, "security revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "release gate evaluation failed")
		return
	}
	writeJSON(w, http.StatusCreated, gate)
}

func (s *Server) securityListReleaseGates(w http.ResponseWriter, _ *http.Request) {
	gates, err := s.m.pg.ListSecurityReleaseGates(100)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "release gates unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"gates": gates})
}
