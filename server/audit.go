package server

import (
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
)

// Audit log API(/api/audit/logs). Follow-up enhancement of the full audit centre.

// GET /api/audit/logs?category=&actor=&action=&result=&limit=&offset=
func (s *Server) auditLogs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	category := strings.TrimSpace(q.Get("category"))
	actor := strings.TrimSpace(q.Get("actor"))
	action := strings.TrimSpace(q.Get("action"))
	result := strings.TrimSpace(q.Get("result"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	var through int64
	if q.Has("through") {
		id, err := strconv.ParseInt(q.Get("through"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "Invalid audit boundary")
			return
		}
		through = id
	}
	logs, total, err := pg.ListAuditLogsThrough(category, actor, action, result, limit, offset, through)
	if err != nil {
		writeErr(w, 500, "Failed to obtain audit log")
		return
	}
	if logs == nil {
		logs = []db.AuditLog{}
	}
	writeJSON(w, 200, map[string]any{"logs": logs, "total": total})
}

// auditActor Remove the user name of the operator from the current request (for audit records).
func auditActor(r *http.Request) string {
	if acc := CurrentAccess(r); acc != nil {
		return acc.User.Username
	}
	return ""
}
