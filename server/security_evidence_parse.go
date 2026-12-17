package server

import (
	"net/http"

	"antifox/security/connectors"
)

// securityParseEvidence normalizes pasted CSV/JSONL/syslog evidence for review.
// It stores nothing and starts no test or tool.
func (s *Server) securityParseEvidence(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, connectors.MaxBytes+64<<10)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid evidence payload")
		return
	}
	result, err := connectors.Parse([]byte(in.Content))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "evidence could not be parsed")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
