package server

import (
	"errors"
	"net/http"

	"antifox/db"
)

// assetCoverage reads or updates per-asset problem-domain coverage. Status is
// review metadata only: it never starts a scan or tool.
func (s *Server) assetCoverage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid asset id")
		return
	}
	if r.Method == http.MethodGet {
		rows, err := s.m.pg.ListAssetDomainCoverage(id)
		if errors.Is(err, db.ErrAssetNotFound) {
			writeErr(w, http.StatusNotFound, "asset not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "asset coverage unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"coverage": rows, "domains": db.AssetProblemDomains, "statuses": db.AssetCoverageStatuses,
		})
		return
	}
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		Domain string `json:"domain"`
		Status string `json:"status"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid coverage payload")
		return
	}
	coverage, err := s.m.pg.SetAssetDomainCoverage(id, in.Domain, in.Status, actor.User.ID, actor.User.Username)
	if errors.Is(err, db.ErrAssetNotFound) {
		writeErr(w, http.StatusNotFound, "asset not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid domain or status")
		return
	}
	writeJSON(w, http.StatusOK, coverage)
}
