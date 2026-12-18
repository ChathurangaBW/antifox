package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"

	"antifox/db"
	"antifox/security/honeypot"
)

// Require one complete JSON value for persisted evidence and decisions. The
// general request decoder accepts a second value after the first one.
func decodeAssetReviewJSON(r *http.Request, v any) error {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("unexpected content after JSON value")
	}
	return nil
}

// An operator explicitly links supplied evidence to an existing asset. This
// records an advisory review only: no target is contacted and no guard is changed.
func (s *Server) securityRecordAssetHoneypot(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid asset id")
		return
	}
	var evidence honeypot.Evidence
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := decodeAssetReviewJSON(r, &evidence); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid honeypot evidence")
		return
	}
	assessment, err := honeypot.Assess(evidence)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "honeypot evidence rejected")
		return
	}
	content, err := json.Marshal(evidence)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid honeypot evidence")
		return
	}
	sealed, err := s.m.secretBox.SealEvidence(content)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "honeypot evidence could not be sealed")
		return
	}
	digest := sha256.Sum256(content)
	review, err := s.m.pg.CreateAssetHoneypotReview(id, assessment.Score, assessment.Level,
		assessment.Signals, hex.EncodeToString(digest[:]), sealed, actor.User.ID)
	if errors.Is(err, db.ErrAssetHoneypotNotFound) {
		writeErr(w, http.StatusNotFound, "asset not found")
		return
	}
	if errors.Is(err, db.ErrAssetHoneypotState) {
		writeErr(w, http.StatusForbidden, "eligible reviewer required")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset honeypot review unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, review)
}

func (s *Server) securityListAssetHoneypot(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid asset id")
		return
	}
	reviews, err := s.m.pg.ListAssetHoneypotReviews(id)
	if errors.Is(err, db.ErrAssetHoneypotNotFound) {
		writeErr(w, http.StatusNotFound, "asset not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset honeypot review unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reviews": reviews})
}

func (s *Server) securityReadAssetHoneypot(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid review id")
		return
	}
	review, sealed, err := s.m.pg.ReadAssetHoneypotReview(id)
	if errors.Is(err, db.ErrAssetHoneypotNotFound) {
		writeErr(w, http.StatusNotFound, "asset review not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset review unavailable")
		return
	}
	content, err := s.m.secretBox.OpenEvidence(sealed)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset evidence key or integrity unavailable")
		return
	}
	digest := sha256.Sum256(content)
	if hex.EncodeToString(digest[:]) != review.EvidenceSHA {
		writeErr(w, http.StatusServiceUnavailable, "asset evidence integrity check failed")
		return
	}
	var evidence honeypot.Evidence
	if err := json.Unmarshal(content, &evidence); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset evidence integrity check failed")
		return
	}
	assessed, err := honeypot.Assess(evidence)
	if err != nil || assessed.Score != review.Score || assessed.Level != review.Level ||
		!reflect.DeepEqual(assessed.Signals, review.Signals) {
		writeErr(w, http.StatusServiceUnavailable, "asset assessment integrity check failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"review": review, "evidence": evidence})
}

func (s *Server) securityReviewAssetHoneypot(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid review id")
		return
	}
	var in struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decodeAssetReviewJSON(r, &in); err != nil ||
		(in.Status != "confirmed" && in.Status != "dismissed") ||
		strings.TrimSpace(in.Reason) == "" || len(in.Reason) > 2000 {
		writeErr(w, http.StatusBadRequest, "review verdict and bounded reason required")
		return
	}
	review, err := s.m.pg.ReviewAssetHoneypot(id, in.Status, in.Reason, actor.User.ID)
	if errors.Is(err, db.ErrAssetHoneypotState) {
		writeErr(w, http.StatusConflict, "pending review and eligible approver required")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "asset review unavailable")
		return
	}
	writeJSON(w, http.StatusOK, review)
}
