package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const scannerEvidenceLimit = 4 << 20

type scannerObservation struct {
	ID         string    `json:"id"`
	Run        string    `json:"run"`
	Tool       string    `json:"tool"`
	Version    string    `json:"version"`
	Revision   string    `json:"revision"`
	Target     string    `json:"target"`
	Template   string    `json:"template"`
	GroupID    string    `json:"group_id"`
	ImportedAt time.Time `json:"imported_at"`
}

func (s *Server) scannerTask(w http.ResponseWriter, r *http.Request, perm string) (int64, bool) {
	access := CurrentAccess(r)
	if access == nil || access.User.ID == "" || !access.Permissions[perm] {
		writeErr(w, http.StatusForbidden, "Scanner evidence permission required")
		return 0, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "Task not found")
		return 0, false
	}
	var ok bool
	err = s.m.pg.QueryRowContext(r.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND
				($2 OR EXISTS (SELECT 1 FROM task_scan_reviewers WHERE task_id=$1 AND user_id=$3))
		)`, id, isAdmin(r), access.User.ID).Scan(&ok)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Scanner evidence unavailable")
		return 0, false
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "Task not found")
	}
	return id, ok
}

func (s *Server) setScannerReviewer(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		writeErr(w, http.StatusForbidden, "Administrator required")
		return
	}
	id, ok := s.scannerTask(w, r, "task:write")
	if !ok {
		return
	}
	var input struct {
		Granted *bool `json:"granted"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if decode(r, &input) != nil || input.Granted == nil {
		writeErr(w, http.StatusBadRequest, "Specify granted as true or false")
		return
	}
	user := r.PathValue("user")
	var err error
	if *input.Granted {
		var result sql.Result
		result, err = s.m.pg.ExecContext(r.Context(), `
			INSERT INTO task_scan_reviewers(task_id,user_id)
			SELECT $1,id FROM rbac_users WHERE id=$2 AND enabled
			ON CONFLICT DO NOTHING`, id, user)
		if err == nil {
			n, _ := result.RowsAffected()
			if n == 0 {
				var exists bool
				err = s.m.pg.QueryRowContext(r.Context(),
					`SELECT EXISTS (SELECT 1 FROM rbac_users WHERE id=$1 AND enabled)`, user).Scan(&exists)
				if err == nil && !exists {
					writeErr(w, http.StatusNotFound, "Enabled user not found")
					return
				}
			}
		}
	} else {
		_, err = s.m.pg.ExecContext(r.Context(), `DELETE FROM task_scan_reviewers WHERE task_id=$1 AND user_id=$2`, id, user)
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not update scanner evidence access")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) scannerEvidence(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scannerTask(w, r, "task:read")
	if !ok {
		return
	}
	before := r.URL.Query().Get("before")
	if before != "" {
		if n, err := strconv.ParseInt(before, 10, 64); err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "Invalid page cursor")
			return
		}
	}
	rows, err := s.m.pg.QueryContext(r.Context(), `
		SELECT id::text, run, tool, version, revision, target, template, group_id, imported_at
		FROM task_scan_observations WHERE task_id=$1 AND
			(NULLIF($2,'') IS NULL OR id < NULLIF($2,'')::bigint)
		ORDER BY id DESC LIMIT 51`, id, before)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Scanner evidence unavailable")
		return
	}
	defer rows.Close()
	items := make([]scannerObservation, 0, 50)
	for rows.Next() {
		var row scannerObservation
		if err := rows.Scan(&row.ID, &row.Run, &row.Tool, &row.Version, &row.Revision, &row.Target,
			&row.Template, &row.GroupID, &row.ImportedAt); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Scanner evidence unavailable")
			return
		}
		items = append(items, row)
	}
	if rows.Err() != nil {
		writeErr(w, http.StatusServiceUnavailable, "Scanner evidence unavailable")
		return
	}
	next := ""
	if len(items) > 50 {
		items = items[:50]
		next = items[49].ID
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "next": next, "can_import": CurrentAccess(r).Permissions["task:write"],
		"can_manage": isAdmin(r) && CurrentAccess(r).Permissions["task:write"],
	})
}

func (s *Server) scannerEvidenceRaw(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scannerTask(w, r, "task:read")
	if !ok {
		return
	}
	record, err := strconv.ParseInt(r.PathValue("record"), 10, 64)
	if err != nil || record <= 0 {
		writeErr(w, http.StatusNotFound, "Scanner record not found")
		return
	}
	var raw string
	err = s.m.pg.QueryRowContext(r.Context(),
		`SELECT raw FROM task_scan_observations WHERE task_id=$1 AND id=$2`, id, record).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "Scanner record not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Scanner evidence unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"raw": raw})
}

func (s *Server) importScannerEvidence(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scannerTask(w, r, "task:write")
	if !ok {
		return
	}
	query := r.URL.Query()
	run, tool := strings.TrimSpace(query.Get("run")), query.Get("tool")
	version, revision := strings.TrimSpace(query.Get("version")), strings.TrimSpace(query.Get("revision"))
	if run == "" || len(run) > 128 || len(version) > 128 || len(revision) > 128 ||
		(tool != "nuclei" && tool != "httpx") || (tool == "httpx" && revision != "") ||
		!utf8.ValidString(run+version+revision) || strings.ContainsRune(run+version+revision, 0) {
		writeErr(w, http.StatusBadRequest, "Invalid scanner or run metadata")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scannerEvidenceLimit))
	if err != nil {
		var max *http.MaxBytesError
		if errors.As(err, &max) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Scanner export exceeds 4 MiB")
		} else {
			writeErr(w, http.StatusBadRequest, "Could not read scanner export")
		}
		return
	}
	tx, err := s.m.pg.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
		return
	}
	defer tx.Rollback()
	// Serialize imports for this task, including imports with overlapping records
	// in a different order. Also recheck that the task hasn't been deleted.
	var locked int64
	err = tx.QueryRowContext(r.Context(), `SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "Task not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
		return
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 64<<10), scannerEvidenceLimit+1)
	var inserted, repeated int64
	for line := 1; scanner.Scan(); line++ {
		raw := scanner.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var item struct {
			URL      string `json:"url"`
			Matched  string `json:"matched-at"`
			Template string `json:"template-id"`
			Matcher  string `json:"matcher-name"`
		}
		if !utf8.Valid(raw) || json.Unmarshal(raw, &item) != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("Line %d: expected a UTF-8 JSON object", line))
			return
		}
		target, template, matcher := item.URL, "", ""
		if tool == "nuclei" {
			target, template, matcher = item.Matched, item.Template, item.Matcher
		}
		if strings.TrimSpace(target) == "" || (tool == "nuclei" && strings.TrimSpace(template) == "") ||
			len(target) > 8192 || len(template) > 256 || len(matcher) > 256 ||
			strings.ContainsRune(target+template+matcher, 0) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("Line %d: invalid or missing scanner fields", line))
			return
		}
		group, _ := json.Marshal([]string{tool, target, template, matcher})
		result, err := tx.ExecContext(r.Context(), `
			INSERT INTO task_scan_observations(task_id,run,tool,version,revision,target,template,group_id,digest,raw)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (task_id,run,tool,digest) DO NOTHING`,
			id, run, tool, version, revision, target, template, scannerHash(group), scannerHash(raw), string(raw))
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
			return
		}
		n, _ := result.RowsAffected()
		inserted += n
		repeated += 1 - n
	}
	if err := scanner.Err(); err != nil {
		writeErr(w, http.StatusBadRequest, "Could not read scanner export")
		return
	}
	if inserted+repeated == 0 {
		writeErr(w, http.StatusBadRequest, "Scanner export is empty")
		return
	}
	if tx.Commit() != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]int64{"inserted": inserted, "already_present": repeated})
}

func scannerHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
