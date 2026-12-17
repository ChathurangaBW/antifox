package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"antifox/security/validation"
)

func (s *Server) securityListHandoffs(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	rows, err := s.m.pg.ListSecurityReviewHandoffs(kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid handoff kind or unavailable registry")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"handoffs": rows})
}

func (s *Server) securityCreateHandoff(w http.ResponseWriter, r *http.Request) {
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
	if strings.HasPrefix(r.URL.Path, "/api/v1/security/validation/plans/") {
		kind = "validation_plan"
	}
	h, err := s.m.pg.CreateSecurityReviewHandoff(kind, id, actor.User.ID)
	if err != nil {
		writeErr(w, http.StatusConflict, "approved latest revision and eligible operator required")
		return
	}
	writeJSON(w, http.StatusCreated, h)
}

func (s *Server) securityExecuteValidation(w http.ResponseWriter, r *http.Request) {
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
	revision, err := s.m.pg.GetSecurityChangeRevision("validation_plan", id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "validation plan unavailable")
		return
	}
	if revision == nil {
		writeErr(w, http.StatusNotFound, "validation plan not found")
		return
	}
	results := validation.Run(revision.Body.Cases)
	passed, failed, unsupported := 0, 0, 0
	for _, result := range results {
		switch result.Status {
		case "passed":
			passed++
		case "failed":
			failed++
		default:
			unsupported++
		}
	}
	raw, err := json.Marshal(results)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "validation result encoding failed")
		return
	}
	run, err := s.m.pg.ExecuteSecurityValidation(id, actor.User.ID, raw, passed, failed, unsupported)
	if err != nil {
		writeErr(w, http.StatusConflict, "approved in-window plan with at least one supported check required")
		return
	}
	writeJSON(w, http.StatusCreated, run)
}

// securityValidationChecks lists the harmless checks a plan case can name.
func (s *Server) securityValidationChecks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"checks": validation.Catalog()})
}

func (s *Server) securityListValidationRuns(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.ListSecurityValidationRuns()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "validation runs unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": rows})
}

func (s *Server) securityCloseEvidence(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid evidence id")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &request); err != nil || request.Reason == "" {
		writeErr(w, http.StatusBadRequest, "close or cancellation reason required")
		return
	}
	h, err := s.m.pg.CloseValidationEvidence(id, actor.User.ID, request.Reason,
		strings.HasSuffix(r.URL.Path, "/cancel"))
	if err != nil {
		writeErr(w, http.StatusConflict, "evidence session is closed or operator is ineligible")
		return
	}
	writeJSON(w, http.StatusOK, h)
}
