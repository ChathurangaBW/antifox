package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"antifox/db"
	"antifox/security/rules"
)

// securityParseRules normalizes Sigma/YARA/Suricata metadata without storing
// or loading a rule.
func (s *Server) securityParseRules(w http.ResponseWriter, r *http.Request) {
	content, ok := s.readRuleContent(w, r)
	if !ok {
		return
	}
	result, err := rules.Parse([]byte(content))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "rule body could not be parsed")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// securityQuarantineRules records parsed metadata for review. The rule text is
// hashed and discarded; nothing becomes active.
func (s *Server) securityQuarantineRules(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	content, ok := s.readRuleContent(w, r)
	if !ok {
		return
	}
	result, err := rules.Parse([]byte(content))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "rule body could not be parsed")
		return
	}
	payload, err := json.Marshal(result.Rules)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule metadata encoding failed")
		return
	}
	digest := sha256.Sum256([]byte(content))
	q, err := s.m.pg.RecordSecurityRuleQuarantine(result.Engine, hex.EncodeToString(digest[:]),
		len(result.Rules), payload, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecurityRuleQuarantineExists) {
		writeErr(w, http.StatusConflict, "rule body already quarantined")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rule quarantine failed")
		return
	}
	writeJSON(w, http.StatusCreated, q)
}

func (s *Server) securityListRuleQuarantine(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.m.pg.ListSecurityRuleQuarantine(100)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rule quarantine unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rows})
}

func (s *Server) readRuleContent(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in struct {
		Content string `json:"content"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, rules.MaxBytes+64<<10)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule payload")
		return "", false
	}
	return in.Content, true
}
