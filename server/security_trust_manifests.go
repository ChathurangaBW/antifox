package server

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strings"

	"antifox/db"
	"antifox/security/keydist"
)

// TrustManifestPinnedKey returns the distribution verification key configured
// for this node. It is public material.
func (m *Manager) TrustManifestPinnedKey() (*ecdsa.PublicKey, error) {
	raw := strings.TrimSpace(os.Getenv("ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY"))
	if raw == "" {
		return nil, errors.New("trust manifest public key is not configured")
	}
	return keydist.ParsePinnedKey([]byte(raw))
}

// securitySubmitTrustManifest verifies a distributed key/bundle manifest
// against the pinned key and records it for review. It never installs a key.
func (s *Server) securitySubmitTrustManifest(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Manifest  string `json:"manifest"`
		Signature string `json:"signature"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, keydist.MaxSize+64<<10)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid trust manifest payload")
		return
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Signature))
	if err != nil || len(signature) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid signature encoding")
		return
	}
	pinned, err := s.m.TrustManifestPinnedKey()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "trust manifest key unavailable")
		return
	}
	raw := []byte(in.Manifest)
	if err := keydist.Verify(raw, signature, pinned); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "trust manifest rejected")
		return
	}
	manifest, err := keydist.Parse(raw)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "trust manifest rejected")
		return
	}
	digest := sha256.Sum256(raw)
	record, err := s.m.pg.RecordSecurityTrustManifest(hex.EncodeToString(digest[:]),
		len(manifest.Keys), len(manifest.Bundles), raw, raw,
		base64.StdEncoding.EncodeToString(signature), actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecurityTrustManifestExists) {
		writeErr(w, http.StatusConflict, "trust manifest already recorded")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "trust manifest recording failed")
		return
	}
	record.Verified = true
	writeJSON(w, http.StatusCreated, record)
}

// securityListTrustManifests returns recorded manifests with a live signature
// check against this node's pinned key.
func (s *Server) securityListTrustManifests(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.m.pg.ListSecurityTrustManifests(100)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "trust manifests unavailable")
		return
	}
	pinned, keyErr := s.m.TrustManifestPinnedKey()
	for _, row := range rows {
		if keyErr != nil {
			continue
		}
		signature, err := base64.StdEncoding.DecodeString(row.Signature)
		row.Verified = err == nil && keydist.Verify(row.Raw, signature, pinned) == nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"manifests": rows})
}
