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

// redactSecrets masks credentials in free text bound for activity storage.
// It is applied on write, so every activity writer gets the same treatment and
// existing call sites cannot forget it. It cannot recover secrets from rows
// written before it existed.
func redactSecrets(s string) string {
	if s == "" {
		return s
	}
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}
