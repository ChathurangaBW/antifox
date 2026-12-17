package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"antifox/db"
	"antifox/security/policybundle"
)

// ErrPolicyKeyNotConfigured distinguishes an unconfigured optional trust key
// from a server failure.
var ErrPolicyKeyNotConfigured = errors.New("policy bundle public key is not configured")

// PolicyBundleTrustedKeys returns the operator-configured verification key
// set. During rotation the environment can hold the outgoing and incoming
// keys together. Only public material is read.
func (m *Manager) PolicyBundleTrustedKeys() ([]policybundle.TrustedKey, error) {
	raw := strings.TrimSpace(os.Getenv("ANTIFOX_POLICY_PUBLIC_KEYS"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("ANTIFOX_POLICY_PUBLIC_KEY"))
	}
	if raw == "" {
		return nil, ErrPolicyKeyNotConfigured
	}
	return policybundle.ParseTrustedKeys([]byte(raw))
}

// securityPolicyKeys reports fingerprints of trusted public keys so an
// operator can confirm a rotation. Private material is never accepted. An
// unconfigured key is a valid empty state, not a service failure.
func (s *Server) securityPolicyKeys(w http.ResponseWriter, _ *http.Request) {
	keys, err := s.m.PolicyBundleTrustedKeys()
	if errors.Is(err, ErrPolicyKeyNotConfigured) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []policybundle.TrustedKey{}, "configured": false})
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy verification keys unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys, "configured": true})
}

// securitySubmitPolicyBundle verifies a detached signature and records the
// bundle for review. It never installs the policies.
func (s *Server) securitySubmitPolicyBundle(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Bundle    string `json:"bundle"`
		Signature string `json:"signature"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, policybundle.MaxSize+64*1024)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid policy bundle submission")
		return
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Signature))
	if err != nil || len(signature) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid signature encoding")
		return
	}
	key, err := s.m.PolicyBundleTrustedKeys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy verification key unavailable")
		return
	}
	verified, err := policybundle.VerifyWithKeys([]byte(in.Bundle), signature, key, time.Now())
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "policy bundle rejected")
		return
	}
	policies, err := json.Marshal(verified.Bundle.Policies)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "policy bundle encoding failed")
		return
	}
	b, err := s.m.pg.RecordSecurityPolicyBundle(verified.Digest, verified.Signer, verified.Bundle.PolicyID,
		verified.Bundle.Version, policies, len(verified.Bundle.Policies), verified.Bundle.ExpiresAt,
		[]byte(in.Bundle), base64.StdEncoding.EncodeToString(signature), actor.User.ID, actor.User.Username)
	switch {
	case errors.Is(err, db.ErrSecurityPolicyBundleExists):
		writeErr(w, http.StatusConflict, "policy bundle already recorded")
		return
	case err != nil:
		writeErr(w, http.StatusServiceUnavailable, "policy bundle recording failed")
		return
	}
	writeJSON(w, http.StatusCreated, b)
}

func (s *Server) securityListPolicyBundles(w http.ResponseWriter, _ *http.Request) {
	bundles, err := s.m.pg.ListSecurityPolicyBundles(100)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "policy bundles unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": bundles})
}

// securityPolicyTrust re-verifies a stored bundle against the current trusted
// key set. It reports status only and never activates a policy.
func (s *Server) securityPolicyTrust(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid policy bundle id")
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
	report := map[string]any{
		"bundle_id": id, "status": material.Status, "policy_count": material.PolicyCount,
		"stored_signer":   material.Signer,
		"expired":         !material.ExpiresAt.After(time.Now()),
		"signature_valid": false, "signer_trusted": false, "trusted": false,
	}
	keys, keyErr := s.m.PolicyBundleTrustedKeys()
	if keyErr != nil {
		report["reason"] = "no trusted verification key configured"
		writeJSON(w, http.StatusOK, report)
		return
	}
	for _, key := range keys {
		if key.Fingerprint == material.Signer {
			report["signer_trusted"] = true
		}
	}
	signature, err := base64.StdEncoding.DecodeString(material.Signature)
	if err != nil {
		report["reason"] = "stored signature is invalid"
		writeJSON(w, http.StatusOK, report)
		return
	}
	verified, err := policybundle.VerifyWithKeys(material.RawBundle, signature, keys, time.Now())
	if err != nil {
		report["reason"] = err.Error()
		writeJSON(w, http.StatusOK, report)
		return
	}
	report["signature_valid"] = true
	report["verified_signer"] = verified.Signer
	report["signer_trusted"] = verified.Signer == material.Signer && report["signer_trusted"] == true
	var policies []struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(material.Policies, &policies)
	allow := 0
	for _, policy := range policies {
		if policy.Action == "allow" {
			allow++
		}
	}
	report["allow_policies"] = allow
	report["trusted"] = report["signer_trusted"] == true && report["expired"] == false
	writeJSON(w, http.StatusOK, report)
}
