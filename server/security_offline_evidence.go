package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"

	"antifox/db"
	"antifox/security/connectors"
)

// securityImportOfflineEvidence links a bounded local CSV/JSONL/syslog body
// to an open approved validation handoff. It does not run a validation tool.
func (s *Server) securityImportOfflineEvidence(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid evidence handoff")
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
	content := []byte(in.Content)
	result, err := connectors.Parse(content)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "evidence could not be parsed")
		return
	}
	sealed, err := s.m.secretBox.SealEvidence(content)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "evidence could not be sealed")
		return
	}
	digest := sha256.Sum256(content)
	evidence, err := s.m.pg.CreateSecurityOfflineEvidence(id, result.Format, len(result.Records),
		hex.EncodeToString(digest[:]), sealed, actor.User.ID)
	if errors.Is(err, db.ErrOfflineEvidenceState) {
		writeErr(w, http.StatusConflict, "open validation handoff and eligible operator required")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence could not be recorded")
		return
	}
	writeJSON(w, http.StatusCreated, evidence)
}

func (s *Server) securityListOfflineEvidence(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid evidence handoff")
		return
	}
	rows, err := s.m.pg.ListSecurityOfflineEvidence(id)
	if errors.Is(err, db.ErrOfflineEvidenceNotFound) {
		writeErr(w, http.StatusNotFound, "evidence handoff not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evidence": rows})
}

func (s *Server) securityReadOfflineEvidence(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid evidence id")
		return
	}
	evidence, sealed, err := s.m.pg.ReadSecurityOfflineEvidence(id)
	if errors.Is(err, db.ErrOfflineEvidenceNotFound) {
		writeErr(w, http.StatusNotFound, "offline evidence not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence unavailable")
		return
	}
	content, err := s.m.secretBox.OpenEvidence(sealed)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence key or integrity unavailable")
		return
	}
	digest := sha256.Sum256(content)
	if hex.EncodeToString(digest[:]) != evidence.SHA256 {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence integrity check failed")
		return
	}
	result, err := connectors.Parse(content)
	if err != nil || result.Format != evidence.Format || len(result.Records) != evidence.RecordCount {
		writeErr(w, http.StatusServiceUnavailable, "offline evidence integrity check failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evidence": evidence, "result": result})
}
