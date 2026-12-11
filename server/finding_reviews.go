package server

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"antifox/db"
)

func (s *Server) findingReviews(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeIDFromPath(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "Invalid finding id")
		return
	}
	history, err := s.m.pg.FindingReviewHistory(id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Finding review history unavailable")
		return
	}
	if history == nil {
		writeErr(w, http.StatusNotFound, "Finding not found")
		return
	}
	writeJSON(w, http.StatusOK, history)
}

func (s *Server) recordFindingReview(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeIDFromPath(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "Invalid finding id")
		return
	}
	access := CurrentAccess(r)
	if access == nil || access.User.ID == "" || !access.Permissions["finding:write"] {
		writeErr(w, http.StatusForbidden, "Finding review permission required")
		return
	}
	var body struct {
		EvidenceVersion string `json:"evidence_version"`
		Verdict         string `json:"verdict"`
		Note            string `json:"note"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid review")
		return
	}
	version, err := hex.DecodeString(body.EvidenceVersion)
	if err != nil || len(version) != 32 {
		writeErr(w, http.StatusBadRequest, "Evidence version is required")
		return
	}
	body.Note = strings.TrimSpace(body.Note)
	if utf8.RuneCountInString(body.Note) > 2000 {
		writeErr(w, http.StatusBadRequest, "Review note must be at most 2000 characters")
		return
	}
	switch body.Verdict {
	case "confirmed", "not_confirmed":
	case "fix_confirmed", "fix_inconclusive":
		if body.Note == "" {
			writeErr(w, http.StatusBadRequest, "Explain what evidence was reviewed for the fix")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "Invalid review verdict")
		return
	}
	err = s.m.pg.RecordFindingReview(id, strings.ToLower(body.EvidenceVersion),
		access.User.ID, access.User.Username, body.Verdict, body.Note)
	if errors.Is(err, db.ErrFindingEvidenceChanged) {
		message := "The evidence changed. Reload and review the current evidence."
		if body.Verdict == "fix_confirmed" {
			message = "Fix confirmation requires a prior confirmed finding and a new evidence attachment or traffic link. Reload before reviewing."
		}
		writeErr(w, http.StatusConflict, message)
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not record finding review")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) setFindingGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeIDFromPath(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "Invalid finding id")
		return
	}
	access := CurrentAccess(r)
	if access == nil || !access.Permissions["finding:write"] {
		writeErr(w, http.StatusForbidden, "Finding review permission required")
		return
	}
	var body struct {
		Primary *string `json:"primary_node_id"`
	}
	if err := decode(r, &body); err != nil || body.Primary == nil {
		writeErr(w, http.StatusBadRequest, "Specify a primary finding or an empty value to ungroup")
		return
	}
	var target int64
	if *body.Primary != "" {
		parsed, err := strconv.ParseInt(*body.Primary, 10, 64)
		if err != nil || parsed <= 0 || parsed == id {
			writeErr(w, http.StatusBadRequest, "Invalid primary finding id")
			return
		}
		target = parsed
	}
	if err := s.m.pg.SetFindingPrimary(id, target); errors.Is(err, db.ErrInvalidFindingGroup) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not save issue grouping")
		return
	}
	primary, err := s.m.pg.FindingPrimaries([]int64{id})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not read saved grouping")
		return
	}
	out := ""
	if primary[id] != 0 {
		out = i64s(primary[id])
	}
	writeJSON(w, http.StatusOK, map[string]string{"primary_node_id": out})
}
