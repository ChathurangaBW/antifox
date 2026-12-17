package server

import (
	"net/http"

	"antifox/security/honeypot"
)

// securityAssessHoneypot scores supplied evidence. It stores nothing and never
// contacts the described host.
func (s *Server) securityAssessHoneypot(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var evidence honeypot.Evidence
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := decode(r, &evidence); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid honeypot evidence")
		return
	}
	assessment, err := honeypot.Assess(evidence)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "honeypot evidence rejected")
		return
	}
	writeJSON(w, http.StatusOK, assessment)
}
