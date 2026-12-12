package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
)

var secretField = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization)$`)

// redactPatterns masks credential-shaped values before activity text is stored.
// They are deliberately narrow: they target named secrets, auth headers, known
// token formats and private-key blocks, not arbitrary high-entropy strings, so
// audit value (commands, targets, ports, paths) is preserved.
var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	// NAME=value / NAME: value for credential-looking names, including
	// prefixed names such as MY_API_KEY or ANTIFOX_LLM_TOKEN.
	{
		regexp.MustCompile(`(?i)([A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret))(["']?)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&|)]+)`),
		`${1}${2}${3}"[REDACTED]"`,
	},
	// Authorization: Bearer/Basic/Token <credential>
	{
		regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]+`),
		`${1}[REDACTED]`,
	},
	// --password value / --password=value
	{
		regexp.MustCompile(`(?i)(--password(?:=|\s+))("[^"]*"|'[^']*'|\S+)`),
		`${1}[REDACTED]`,
	},
	// sshpass -p value
	{
		regexp.MustCompile(`(?i)\b(sshpass\s+-p\s*)("[^"]*"|'[^']*'|\S+)`),
		`${1}[REDACTED]`,
	},
	// curl -u user:password
	{
		regexp.MustCompile(`(?i)\b(curl\b[^|;&\n]*?\s-u\s+)("[^"]*"|'[^']*'|\S+)`),
		`${1}[REDACTED]`,
	},
	// Credentials embedded in a URL: scheme://user:password@host
	{
		regexp.MustCompile(`\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`),
		`${1}${2}:[REDACTED]@`,
	},
	// Well-known token formats: GitHub, OpenAI-style, AWS access key, Slack.
	{
		regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`),
		`[REDACTED]`,
	},
	// PEM private-key blocks (multi-line).
	{
		regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
		`[REDACTED PRIVATE KEY]`,
	},
}

// RedactSecrets edits JSON values, never the surrounding JSON syntax. Splice
// only changed tokens so numbers, duplicate fields and whitespace survive.
func RedactSecrets(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	if !json.Valid([]byte(s)) {
		// Activity previews can be "label {JSON}" truncated at the first
		// line or byte limit. Never regex-edit the encoded string contents.
		return redactPreview(s)
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var out strings.Builder
	last := 0
	limit := int64(len(strings.TrimRight(s, " \t\r\n")))
	for dec.InputOffset() < limit {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return `"[REDACTED]"`
		}
		text, ok := tok.(string)
		if !ok {
			continue
		}
		end := int(dec.InputOffset())
		rest := strings.TrimLeft(s[end:], " \t\r\n")
		var replacement []byte
		if strings.HasPrefix(rest, ":") {
			if !secretField.MatchString(text) {
				continue
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return `"[REDACTED]"`
			}
			end = int(dec.InputOffset())
			start = end - len(raw)
			replacement = []byte(`"[REDACTED]"`)
		} else {
			masked := redactText(text)
			if masked == text {
				continue
			}
			start += strings.IndexByte(s[start:end], '"')
			replacement, _ = json.Marshal(masked)
		}
		out.WriteString(s[last:start])
		out.Write(replacement)
		last = end
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

var previewObject = regexp.MustCompile(`\{[ \t\r\n]*"`)

func redactPreview(s string) string {
	var out strings.Builder
	for {
		match := previewObject.FindStringIndex(s)
		if match == nil {
			out.WriteString(redactText(s))
			break
		}
		i := match[0]
		out.WriteString(redactText(s[:i]))
		dec := json.NewDecoder(strings.NewReader(s[i:]))
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			out.WriteString("[REDACTED]")
			break
		}
		out.WriteString(RedactSecrets(string(raw)))
		s = s[i+len(raw):]
	}
	return out.String()
}

func redactText(s string) string {
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// RedactActivityHistory applies RedactSecrets to activity text written before
// redaction existed. With dryRun it only counts; otherwise matching rows are
// updated. It returns how many rows were scanned and how many had a summary or
// detail that changed (or would change). It never touches non-text columns, so
// the audit trail (ids, tools, timestamps, error flags) is preserved.
func (d *DB) RedactActivityHistory(dryRun bool) (scanned, matched int, err error) {
	tx, err := d.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: dryRun, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	for _, table := range []string{"activity", "conversation_activities"} {
		var last int64
		for {
			rows, err := tx.Query(`SELECT id, COALESCE(summary,''), COALESCE(detail,'')
FROM `+table+` WHERE id > $1 ORDER BY id LIMIT 500`, last)
			if err != nil {
				return scanned, matched, err
			}
			type rec struct {
				id              int64
				summary, detail string
			}
			var batch []rec
			for rows.Next() {
				var r rec
				if err := rows.Scan(&r.id, &r.summary, &r.detail); err != nil {
					rows.Close()
					return scanned, matched, err
				}
				batch = append(batch, r)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return scanned, matched, err
			}
			rows.Close()
			if len(batch) == 0 {
				break
			}
			for _, r := range batch {
				scanned++
				last = r.id
				rs, rd := RedactSecrets(r.summary), RedactSecrets(r.detail)
				if rs == r.summary && rd == r.detail {
					continue
				}
				matched++
				if dryRun {
					continue
				}
				if _, err := tx.Exec(`UPDATE `+table+`
SET summary=CASE WHEN summary IS NULL THEN NULL ELSE $2::text END,
    detail=CASE WHEN detail IS NULL THEN NULL ELSE $3::text END WHERE id=$1`, r.id, rs, rd); err != nil {
					return scanned, matched, err
				}
			}
		}
	}
	return scanned, matched, tx.Commit()
}
