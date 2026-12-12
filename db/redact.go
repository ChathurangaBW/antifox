package db

import "regexp"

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
		regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		`[REDACTED PRIVATE KEY]`,
	},
}

// RedactSecrets masks credentials in free text bound for activity storage.
// It is applied on write, so every activity writer gets the same treatment and
// existing call sites cannot forget it. It cannot recover secrets from rows
// written before it existed.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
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
	for _, table := range []string{"activity", "conversation_activities"} {
		var last int64
		for {
			rows, err := d.Query(`SELECT id, COALESCE(summary,''), COALESCE(detail,'')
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
				if _, err := d.Exec(`UPDATE `+table+`
SET summary=NULLIF($2,''), detail=NULLIF($3,'') WHERE id=$1`, r.id, rs, rd); err != nil {
					return scanned, matched, err
				}
			}
		}
	}
	return scanned, matched, nil
}
