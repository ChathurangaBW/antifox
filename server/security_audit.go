package server

import (
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) securityListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if strings.HasSuffix(r.URL.Path, "/export") {
		if limit <= 0 || limit > 500 {
			limit = 500
		}
	}
	logs, total, err := s.m.pg.ListSecurityAudit(limit, offset)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "security audit unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "total": total})
}
