package db

import (
	"encoding/json"
	"strings"
)

func secretAuditKey(key string) bool {
	k := strings.ToLower(key)
	for _, part := range []string{"password", "passwd", "token", "secret", "dsn", "authorization", "cookie", "credential", "api_key", "api-key", "apikey", "private_key", "private-key"} {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

// RedactSecurityAuditDetail drops credential-shaped keys. Security exports
// must not replay feed tokens or passwords.
func RedactSecurityAuditDetail(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if secretAuditKey(k) {
			continue
		}
		out[k] = v
	}
	return out
}

// ListSecurityAudit returns category=security rows with redacted details.
func (d *DB) ListSecurityAudit(limit, offset int) ([]AuditLog, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE category='security'`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`SELECT id,created_at,actor,category,action,result,ip,message,detail
		FROM audit_logs WHERE category='security' ORDER BY id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var a AuditLog
		var detailRaw []byte
		if err := rows.Scan(&a.ID, &a.CreatedAt, &a.Actor, &a.Category, &a.Action, &a.Result, &a.IP, &a.Message, &detailRaw); err != nil {
			return nil, 0, err
		}
		if len(detailRaw) > 0 {
			_ = json.Unmarshal(detailRaw, &a.Detail)
		}
		a.Detail = RedactSecurityAuditDetail(a.Detail)
		out = append(out, a)
	}
	if out == nil {
		out = []AuditLog{}
	}
	return out, total, rows.Err()
}
