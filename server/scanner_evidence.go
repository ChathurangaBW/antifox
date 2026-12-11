package server

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const scannerEvidenceLimit = 4 << 20

func scannerEvidenceSource(tool string) bool {
	switch tool {
	case "nuclei", "nuclei-templates", "httpx", "subfinder", "katana", "naabu", "cvemap":
		return true
	}
	return false
}

func scannerRecord(tool string, raw []byte) (target, template, qualifier string, err error) {
	var item map[string]json.RawMessage
	if !utf8.Valid(raw) || json.Unmarshal(raw, &item) != nil || item == nil {
		return "", "", "", errors.New("expected a UTF-8 JSON object")
	}
	text := func(key string) string {
		var value string
		_ = json.Unmarshal(item[key], &value)
		return value
	}
	switch tool {
	case "nuclei":
		target, template, qualifier = text("matched-at"), text("template-id"), text("matcher-name")
		if strings.TrimSpace(template) == "" {
			return "", "", "", errors.New("missing Nuclei template-id")
		}
	case "nuclei-templates":
		template = text("id")
		if template == "" {
			template = text("template-id")
		}
		target = template
		if p := text("path"); p != "" {
			if len(p) > 512 || strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
				return "", "", "", errors.New("invalid template path in manifest")
			}
			qualifier = p
		}
	case "httpx":
		target = text("url")
	case "subfinder":
		target = text("host")
	case "katana":
		var request struct {
			Endpoint string `json:"endpoint"`
			Method   string `json:"method"`
		}
		if json.Unmarshal(item["request"], &request) != nil {
			return "", "", "", errors.New("expected a Katana request object")
		}
		target, qualifier = request.Endpoint, request.Method
	case "naabu":
		host := text("host")
		if strings.TrimSpace(host) == "" {
			host = text("ip")
		}
		var port int
		if json.Unmarshal(item["port"], &port) != nil || strings.TrimSpace(host) == "" || port < 1 || port > 65535 {
			return "", "", "", errors.New("expected a host or IP and a valid port")
		}
		target, qualifier = net.JoinHostPort(host, strconv.Itoa(port)), text("protocol")
	case "cvemap":
		target = text("cve_id")
	}
	if strings.TrimSpace(target) == "" || len(target) > 8192 || len(template) > 256 ||
		len(qualifier) > 256 || strings.ContainsRune(target+template+qualifier, 0) {
		return "", "", "", errors.New("invalid or missing source fields")
	}
	return target, template, qualifier, nil
}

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
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeErr(w, http.StatusBadRequest, "Invalid page limit (1-200)")
			return
		}
		limit = n
	}
	// ORDER BY must use the numeric column, not the id::text output alias:
	// ordering the text form puts "99" ahead of "105" and makes the numeric
	// cursor skip/duplicate rows across pages.
	rows, err := s.m.pg.QueryContext(r.Context(), `
		SELECT id::text AS record_id, run, tool, version, revision, target, template, group_id, imported_at
		FROM task_scan_observations WHERE task_id=$1 AND
			(NULLIF($2,'') IS NULL OR id < NULLIF($2,'')::bigint)
		ORDER BY id DESC LIMIT $3`, id, before, limit+1)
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
	if len(items) > limit {
		items = items[:limit]
		next = items[limit-1].ID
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
		!scannerEvidenceSource(tool) || (revision != "" && tool != "nuclei" && tool != "nuclei-templates") ||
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
	label := "Line"
	records := func(yield func(int, []byte) bool) {
		line := 0
		for raw := range bytes.SplitSeq(body, []byte{'\n'}) {
			line++
			if len(bytes.TrimSpace(raw)) != 0 && !yield(line, bytes.TrimSuffix(raw, []byte{'\r'})) {
				return
			}
		}
	}
	if tool == "cvemap" && bytes.HasPrefix(bytes.TrimSpace(body), []byte{'['}) {
		var items []json.RawMessage
		if json.Unmarshal(body, &items) != nil {
			writeErr(w, http.StatusBadRequest, "Invalid CVEMap JSON array")
			return
		}
		label = "Record"
		records = func(yield func(int, []byte) bool) {
			for i, raw := range items {
				if !yield(i+1, raw) {
					return
				}
			}
		}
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
	var inserted, repeated int64
	for index, raw := range records {
		target, template, qualifier, err := scannerRecord(tool, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s %d: %s", label, index, err))
			return
		}
		group, _ := json.Marshal([]string{tool, target, template, qualifier})
		canonical := canonicalRecord(raw)
		// Dedup must survive the canonical-digest upgrade: rows imported
		// before v2.1.14 carry the hash of their raw bytes, so match those
		// by legacy digest, by canonical digest, or — for a reformatted
		// retry of a legacy row — by comparing canonical forms of stored
		// originals. PostgreSQL jsonb is only a prefilter (its numeric
		// equality conflates 1.0 with 1.00); the Go-side literal
		// comparison is authoritative, matching the standalone importer.
		// The task row lock above serializes imports per task, so this
		// check-then-insert cannot race.
		var exists bool
		if err := tx.QueryRowContext(r.Context(), `
			SELECT EXISTS(SELECT 1 FROM task_scan_observations
				WHERE task_id=$1 AND run=$2 AND tool=$3 AND digest IN ($4,$5))`,
			id, run, tool, scannerHash(canonical), scannerHash(raw)).Scan(&exists); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
			return
		}
		if !exists {
			candidates, err := tx.QueryContext(r.Context(), `
				SELECT raw FROM task_scan_observations
				WHERE task_id=$1 AND run=$2 AND tool=$3 AND raw::jsonb::text = $4::jsonb::text`,
				id, run, tool, string(canonical))
			if err != nil {
				writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
				return
			}
			for candidates.Next() {
				var stored string
				if err := candidates.Scan(&stored); err != nil {
					candidates.Close()
					writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
					return
				}
				if string(canonicalRecord([]byte(stored))) == string(canonical) {
					exists = true
					break
				}
			}
			if err := candidates.Err(); err != nil {
				candidates.Close()
				writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
				return
			}
			candidates.Close()
		}
		if exists {
			repeated++
			continue
		}
		result, err := tx.ExecContext(r.Context(), `
			INSERT INTO task_scan_observations(task_id,run,tool,version,revision,target,template,group_id,digest,raw)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (task_id,run,tool,digest) DO NOTHING`,
			id, run, tool, version, revision, target, template, scannerHash(group), scannerHash(canonical), string(raw))
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Could not import scanner evidence")
			return
		}
		n, _ := result.RowsAffected()
		inserted += n
		repeated += 1 - n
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

// canonicalRecord renders a JSON object with sorted keys and no insignificant
// whitespace, so the same record re-exported with different key order or
// spacing deduplicates. Numbers keep their literal form (UseNumber). The
// stored raw record is untouched; only the dedup digest uses this form.
func canonicalRecord(raw []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}

func scannerHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
