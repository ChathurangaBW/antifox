package server

import (
	"errors"
	"net/http"

	"antifox/db"
)

// securitySealTimeline appends a hash-chain segment over new security audit
// rows. Sealing copies no audit detail; it stores only digests and counts.
func (s *Server) securitySealTimeline(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	segment, err := s.m.pg.SealSecurityTimeline(actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrTimelineEmpty) {
		writeErr(w, http.StatusConflict, "no new security audit rows to seal")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "timeline sealing failed")
		return
	}
	writeJSON(w, http.StatusCreated, segment)
}

// securityTimelineStatus lists chain segments and verifies every link against
// the audit rows it covers.
func (s *Server) securityTimelineStatus(w http.ResponseWriter, _ *http.Request) {
	segments, err := s.m.pg.ListSecurityTimelineSegments(100)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "timeline unavailable")
		return
	}
	verified, err := s.m.pg.VerifySecurityTimeline()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "timeline verification unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"segments": segments, "verified": verified})
}
