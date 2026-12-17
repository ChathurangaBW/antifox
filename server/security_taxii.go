package server

import (
	"errors"
	"net/http"

	"antifox/db"
	"antifox/security/taxii"
)

// securitySourceByID returns registry metadata for one source.
func (s *Server) securitySourceByID(id int64) (*db.SecuritySource, error) {
	sources, err := s.m.pg.ListSecuritySources()
	if err != nil {
		return nil, err
	}
	for i := range sources {
		if sources[i].ID == id {
			return &sources[i], nil
		}
	}
	return nil, db.ErrSecuritySourceNotFound
}

// securityDiscoverSource lists TAXII collections for an operator to choose.
// Nothing is stored or enabled by discovery.
func (s *Server) securityDiscoverSource(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid source id")
		return
	}
	source, err := s.securitySourceByID(id)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, http.StatusNotFound, "security source not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "security sources unavailable")
		return
	}
	if source.SourceType != "taxii" {
		writeErr(w, http.StatusBadRequest, "source is not TAXII")
		return
	}
	token, err := s.m.SourceAuthToken(id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "source credential unavailable")
		return
	}
	collections, err := taxii.Discover(r.Context(), taxii.Client(), source.SourceURI, token)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "TAXII discovery failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"collections": collections})
}

// securitySetSourceCollection records the chosen TAXII collection. It does not
// enable the source or start a scheduler.
func (s *Server) securitySetSourceCollection(w http.ResponseWriter, r *http.Request) {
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
		CollectionID string `json:"collection_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid TAXII collection")
		return
	}
	source, err := s.m.pg.SetSecuritySourceCollection(id, in.CollectionID, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, http.StatusNotFound, "TAXII source not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid TAXII collection")
		return
	}
	writeJSON(w, http.StatusOK, source)
}
