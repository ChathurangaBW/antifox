package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"antifox/db"
	"antifox/security/policybundle"
)

// securityActivatePolicyBundle records a restrict-only activation for a bundle
// whose stored exact bytes still verify against the current trusted keys.
// Allow policies are discarded, so activation can never widen permissions.
func (s *Server) securityActivatePolicyBundle(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid policy bundle id")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid activation payload")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len(reason) > 256 {
		writeErr(w, http.StatusBadRequest, "activation reason is required")
		return
	}
	material, err := s.m.pg.SecurityPolicyBundleMaterial(id)
	if errors.Is(err, db.ErrSecurityPolicyBundleNotFound) {
		writeErr(w, http.StatusNotFound, "policy bundle not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy bundle unavailable")
		return
	}
	keys, err := s.m.PolicyBundleTrustedKeys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy verification key unavailable")
		return
	}
	signature, err := base64.StdEncoding.DecodeString(material.Signature)
	if err != nil || len(signature) == 0 {
		writeErr(w, http.StatusUnprocessableEntity, "stored signature is invalid")
		return
	}
	verified, err := policybundle.VerifyWithKeys(material.RawBundle, signature, keys, time.Now())
	if err != nil || verified.Signer != material.Signer {
		writeErr(w, http.StatusUnprocessableEntity, "policy bundle is not currently trusted")
		return
	}
	var entries []struct {
		ID      string `json:"id"`
		Action  string `json:"action"`
		Match   string `json:"match"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(material.Policies, &entries); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "policy content is invalid")
		return
	}
	restricted := []map[string]string{}
	for _, entry := range entries {
		action := strings.ToLower(strings.TrimSpace(entry.Action))
		match := strings.TrimSpace(entry.Match)
		if (action != "deny" && action != "ask") || match == "" {
			continue // allow entries and empty matchers are never activated
		}
		restricted = append(restricted, map[string]string{
			"id": entry.ID, "action": action, "match": match, "message": entry.Message,
		})
	}
	if len(restricted) == 0 {
		writeErr(w, http.StatusUnprocessableEntity, "bundle contains no restrictive policies")
		return
	}
	raw, err := json.Marshal(restricted)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "activation encoding failed")
		return
	}
	activation, err := s.m.pg.ActivateSecurityPolicyBundle(id, material.Digest, raw, len(restricted),
		actor.User.ID, actor.User.Username, reason)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy activation failed")
		return
	}
	writeJSON(w, http.StatusCreated, activation)
}

// securityRevokePolicyActivation ends one active restrict-only activation.
func (s *Server) securityRevokePolicyActivation(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid activation id")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decode(r, &in); err != nil || strings.TrimSpace(in.Reason) == "" {
		writeErr(w, http.StatusBadRequest, "revocation reason is required")
		return
	}
	activation, err := s.m.pg.RevokeSecurityPolicyActivation(id, actor.User.ID, actor.User.Username, strings.TrimSpace(in.Reason))
	if errors.Is(err, db.ErrSecurityPolicyActivation) {
		writeErr(w, http.StatusConflict, "activation is not active")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy revocation failed")
		return
	}
	writeJSON(w, http.StatusOK, activation)
}

func (s *Server) securityListPolicyActivations(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.m.pg.ListSecurityPolicyActivations(50)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy activations unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"activations": rows})
}
