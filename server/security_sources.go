package server

import (
	"errors"
	"net/http"
	"strings"

	"antifox/db"
)

// SourceAuthToken is for a future reviewed puller, never for an API response.
// A missing/wrong instance key fails closed; ciphertext is never a token.
func (m *Manager) SourceAuthToken(id int64) (string, error) {
	stored, err := m.pg.StoredSecuritySourceToken(id)
	if err != nil {
		return "", err
	}
	return m.secretBox.Open(stored)
}

func (s *Server) securityListSources(w http.ResponseWriter, _ *http.Request) {
	sources, err := s.m.pg.ListSecuritySources()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "security sources unavailable")
		return
	}
	for i := range sources {
		if sources[i].AuthTokenSet {
			_, err := s.m.SourceAuthToken(sources[i].ID)
			sources[i].AuthTokenUnreadable = err != nil
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

// securitySetSourceInterval sets the minimum cadence for this source only.
// The global scheduler remains opt-in and this does not enable the source.
func (s *Server) securitySetSourceInterval(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid source id")
		return
	}
	var in struct {
		Seconds *int `json:"poll_interval_seconds"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	if err := decode(r, &in); err != nil || in.Seconds == nil || *in.Seconds < 300 || *in.Seconds > 86400 {
		writeErr(w, http.StatusBadRequest, "interval must be 300–86400 seconds")
		return
	}
	source, err := s.m.pg.SetSecuritySourceInterval(id, *in.Seconds, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, http.StatusNotFound, "security source not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "source interval update failed")
		return
	}
	writeJSON(w, http.StatusOK, source)
}

// POST /api/v1/security/intel/sources registers a disabled feed. No network
// fetch or auto-scheduling is performed by this endpoint.
func (s *Server) securityCreateSource(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Name         string `json:"name"`
		SourceType   string `json:"source_type"`
		SourceURI    string `json:"source_uri"`
		CollectionID string `json:"collection_id"`
		AuthToken    string `json:"auth_token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &in); err != nil || len(in.AuthToken) > 512 {
		writeErr(w, http.StatusBadRequest, "invalid source definition")
		return
	}
	sealed, err := s.m.secretBox.Seal(strings.TrimSpace(in.AuthToken))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "source credential unavailable")
		return
	}
	source, err := s.m.pg.CreateSecuritySource(in.Name, in.SourceType, in.SourceURI, in.CollectionID, sealed,
		actor.User.ID, actor.User.Username)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid or duplicate security source")
		return
	}
	writeJSON(w, http.StatusCreated, source)
}

// PUT /api/v1/security/intel/sources/{id}/credential replaces a sealed token,
// or clears an optional token when the supplied value is empty.
func (s *Server) securityReplaceSourceCredential(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid source id")
		return
	}
	var in struct {
		AuthToken *string `json:"auth_token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := decode(r, &in); err != nil || in.AuthToken == nil || len(*in.AuthToken) > 512 {
		writeErr(w, http.StatusBadRequest, "invalid source credential")
		return
	}
	sealed, err := s.m.secretBox.Seal(strings.TrimSpace(*in.AuthToken))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "source credential unavailable")
		return
	}
	source, err := s.m.pg.ReplaceSecuritySourceToken(id, sealed, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, http.StatusNotFound, "security source not found or credential required")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "source credential update failed")
		return
	}
	writeJSON(w, http.StatusOK, source)
}
