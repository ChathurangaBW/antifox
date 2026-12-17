package server

import (
	"net/http"
	"strings"

	"antifox/db"
)

func changeKind(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/api/v1/security/validation/plans") {
		return "validation_plan"
	}
	return "proposal"
}

func (s *Server) securityListChanges(w http.ResponseWriter, r *http.Request) {
	revisions, err := s.m.pg.ListSecurityChangeRevisions(changeKind(r))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "review subjects unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revisions})
}

func (s *Server) securityCreateChange(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified author required")
		return
	}
	var priorID int64
	if r.PathValue("id") != "" {
		var ok bool
		priorID, ok = pathInt(r, "id")
		if !ok || priorID <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid revision id")
			return
		}
	}
	var body db.SecurityChangeBody
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid review content")
		return
	}
	revision, err := s.m.pg.CreateSecurityChangeRevision(changeKind(r), priorID, actor.User.ID, body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid or stale review content")
		return
	}
	writeJSON(w, http.StatusCreated, revision)
}

func (s *Server) securityDecideChange(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified approver required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	approve := strings.HasSuffix(r.URL.Path, "/approve")
	revision, vote, err := s.m.pg.DecideSecurityChangeRevision(changeKind(r), id, actor.User.ID, approve)
	if err != nil {
		writeErr(w, http.StatusConflict, "review subject cannot accept this vote")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": revision, "vote": vote})
}
