// Package rules parses Sigma, YARA and Suricata rule text into review
// metadata. It never compiles, evaluates or loads a rule: the output is inert
// quarantine data for an operator.
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// MaxBytes bounds one submitted rule body.
	MaxBytes = 1 << 20
	// MaxRules bounds one parse.
	MaxRules = 1000
	// MaxField bounds one normalized metadata value.
	MaxField = 2048
)

// Rule is inert metadata extracted from a rule file.
type Rule struct {
	Engine   string            `json:"engine"`
	Name     string            `json:"name"`
	ID       string            `json:"id,omitempty"`
	Severity string            `json:"severity,omitempty"`
	Action   string            `json:"action,omitempty"`
	Tags     []string          `json:"tags,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

// Result is one parsed rule body.
type Result struct {
	Engine string `json:"engine"`
	Rules  []Rule `json:"rules"`
}

// Parse detects the rule language and extracts bounded metadata.
func Parse(body []byte) (*Result, error) {
	if len(body) == 0 || len(body) > MaxBytes {
		return nil, errors.New("rule body size out of range")
	}
	text := string(body)
	switch detect(text) {
	case "yara":
		return parseYARA(text)
	case "sigma":
		return parseSigma(body)
	case "suricata":
		return parseSuricata(text)
	default:
		return nil, errors.New("unrecognized rule format")
	}
}

var (
	yaraHeader = regexp.MustCompile(`(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{`)
	sigmaTitle = regexp.MustCompile(`(?m)^title:\s*\S`)
	suricataLn = regexp.MustCompile(`(?m)^\s*(alert|pass|drop|reject|rejectsrc|rejectdst|rejectboth)\s+[a-z0-9]+\s+\S+\s+\S+\s+(?:->|<>)\s+\S+\s+\S+\s*\(`)
)

func detect(text string) string {
	switch {
	case yaraHeader.MatchString(text):
		return "yara"
	case sigmaTitle.MatchString(text) && strings.Contains(text, "detection:"):
		return "sigma"
	case suricataLn.MatchString(text):
		return "suricata"
	default:
		return ""
	}
}

func field(fields map[string]string, key, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if len(value) > MaxField {
		return fmt.Errorf("%s exceeds metadata limit", key)
	}
	fields[key] = value
	return nil
}

func stringList(value any) []string {
	items, ok := value.([]any)
	if !ok {
		if single, ok := value.(string); ok {
			return []string{single}
		}
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			out = append(out, strings.TrimSpace(text))
		}
	}
	return out
}

func parseSigma(body []byte) (*Result, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	result := &Result{Engine: "sigma", Rules: []Rule{}}
	seen := map[string]bool{}
	for {
		var doc map[string]any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid sigma yaml: %w", err)
		}
		if len(doc) == 0 {
			continue
		}
		title, _ := doc["title"].(string)
		if strings.TrimSpace(title) == "" {
			return nil, errors.New("sigma document missing title")
		}
		if len(result.Rules) >= MaxRules {
			return nil, errors.New("too many rules")
		}
		rule := Rule{Engine: "sigma", Name: title}
		if id, ok := doc["id"].(string); ok {
			rule.ID = id
		}
		if level, ok := doc["level"].(string); ok {
			rule.Severity = level
		}
		rule.Tags = stringList(doc["tags"])
		fields := map[string]string{}
		for _, key := range []string{"status", "description", "author"} {
			if value, ok := doc[key].(string); ok {
				if err := field(fields, key, value); err != nil {
					return nil, err
				}
			}
		}
		if logsource, ok := doc["logsource"].(map[string]any); ok {
			for _, key := range []string{"product", "category", "service"} {
				if value, ok := logsource[key].(string); ok {
					if err := field(fields, "logsource_"+key, value); err != nil {
						return nil, err
					}
				}
			}
		}
		if detection, ok := doc["detection"].(map[string]any); ok {
			fields["detection_keys"] = strconv.Itoa(len(detection))
		}
		if len(fields) > 0 {
			rule.Fields = fields
		}
		key := rule.ID
		if key == "" {
			key = strings.ToLower(title)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate sigma rule %q", key)
		}
		seen[key] = true
		result.Rules = append(result.Rules, rule)
	}
	if len(result.Rules) == 0 {
		return nil, errors.New("no sigma rules")
	}
	return result, nil
}

func parseYARA(text string) (*Result, error) {
	result := &Result{Engine: "yara", Rules: []Rule{}}
	seen := map[string]bool{}
	offset := 0
	for _, match := range yaraHeader.FindAllStringSubmatchIndex(text, -1) {
		if err := checkYARAGap(text[offset:match[0]]); err != nil {
			return nil, err
		}
		name := text[match[2]:match[3]]
		closeAt, err := matchingBrace(text, match[1]-1)
		if err != nil {
			return nil, fmt.Errorf("yara rule %q: %w", name, err)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate yara rule %q", name)
		}
		seen[name] = true
		if len(result.Rules) >= MaxRules {
			return nil, errors.New("too many rules")
		}
		rule := Rule{Engine: "yara", Name: name}
		fields := map[string]string{}
		if err := parseYARAMeta(text[match[1]:closeAt], fields); err != nil {
			return nil, fmt.Errorf("yara rule %q: %w", name, err)
		}
		if len(fields) > 0 {
			rule.Fields = fields
		}
		result.Rules = append(result.Rules, rule)
		offset = closeAt + 1
	}
	if err := checkYARAGap(text[offset:]); err != nil {
		return nil, err
	}
	if len(result.Rules) == 0 {
		return nil, errors.New("no yara rules")
	}
	return result, nil
}

// checkYARAGap accepts only comments, blank lines and import/include directives
// between rule declarations.
func checkYARAGap(gap string) error {
	inBlock := false
	for _, line := range strings.Split(gap, "\n") {
		trimmed := strings.TrimSpace(line)
		if inBlock {
			if strings.Contains(trimmed, "*/") {
				inBlock = false
			}
			continue
		}
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "//"):
		case strings.HasPrefix(trimmed, "/*"):
			inBlock = !strings.Contains(trimmed[2:], "*/")
		case strings.HasPrefix(trimmed, "import "), strings.HasPrefix(trimmed, "include "):
		default:
			return fmt.Errorf("unexpected content outside a yara rule: %q", trimmed)
		}
	}
	if inBlock {
		return errors.New("unterminated yara comment")
	}
	return nil
}

func matchingBrace(text string, open int) (int, error) {
	depth := 0
	inString := false
	inLineComment := false
	inBlockComment := false
	for i := open; i < len(text); i++ {
		c := text[i]
		switch {
		case inLineComment:
			if c == '\n' {
				inLineComment = false
			}
		case inBlockComment:
			if c == '*' && i+1 < len(text) && text[i+1] == '/' {
				inBlockComment = false
				i++
			}
		case inString:
			if c == '\\' {
				i++
			} else if c == '"' {
				inString = false
			}
		default:
			switch c {
			case '"':
				inString = true
			case '/':
				if i+1 < len(text) && text[i+1] == '/' {
					inLineComment = true
					i++
				} else if i+1 < len(text) && text[i+1] == '*' {
					inBlockComment = true
					i++
				}
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return i, nil
				}
			}
		}
	}
	return 0, errors.New("unterminated rule body")
}

func parseYARAMeta(body string, fields map[string]string) error {
	lines := strings.Split(body, "\n")
	inMeta := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed, "=") {
			inMeta = trimmed == "meta:"
			continue
		}
		if !inMeta || trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"`)
		if err := field(fields, key, value); err != nil {
			return err
		}
	}
	return nil
}

func parseSuricata(text string) (*Result, error) {
	result := &Result{Engine: "suricata", Rules: []Rule{}}
	seen := map[string]bool{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\")) + " " + strings.TrimSpace(lines[i])
		}
		rule, err := parseSuricataLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", start, err)
		}
		if rule.ID != "" && seen[rule.ID] {
			return nil, fmt.Errorf("duplicate suricata sid %q", rule.ID)
		}
		if rule.ID != "" {
			seen[rule.ID] = true
		}
		if len(result.Rules) >= MaxRules {
			return nil, errors.New("too many rules")
		}
		result.Rules = append(result.Rules, rule)
	}
	if len(result.Rules) == 0 {
		return nil, errors.New("no suricata rules")
	}
	return result, nil
}

var suricataHeader = regexp.MustCompile(`^(alert|pass|drop|reject|rejectsrc|rejectdst|rejectboth)\s+([a-z0-9]+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$`)

func parseSuricataLine(line string) (Rule, error) {
	match := suricataHeader.FindStringSubmatch(line)
	if match == nil {
		return Rule{}, errors.New("invalid suricata rule header")
	}
	options, err := splitOptions(match[8])
	if err != nil {
		return Rule{}, err
	}
	rule := Rule{Engine: "suricata", Action: match[1]}
	fields := map[string]string{"proto": match[2], "src": match[3] + ":" + match[4], "dst": match[6] + ":" + match[7]}
	for _, option := range options {
		key, value, hasValue := strings.Cut(option, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
		}
		if !hasValue {
			if key != "" {
				fields[key] = "true"
			}
			continue
		}
		switch key {
		case "msg":
			rule.Name = value
		case "sid":
			rule.ID = value
		case "priority":
			rule.Severity = value
		case "classtype":
			fields["classtype"] = value
		case "rev":
			fields["rev"] = value
		case "metadata", "reference":
			fields[key] = strings.TrimSpace(fields[key] + " " + value)
		default:
			fields[key] = value
		}
	}
	if rule.Name == "" {
		if rule.ID != "" {
			rule.Name = "suricata-" + rule.ID
		} else {
			rule.Name = "unnamed-suricata-rule"
		}
	}
	for key, value := range fields {
		if len(value) > MaxField {
			return Rule{}, fmt.Errorf("%s exceeds metadata limit", key)
		}
	}
	rule.Fields = fields
	return rule, nil
}

func splitOptions(raw string) ([]string, error) {
	var out []string
	var current strings.Builder
	quoted := false
	escaped := false
	for _, r := range raw {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\':
			current.WriteRune(r)
			escaped = true
		case r == '"':
			quoted = !quoted
			current.WriteRune(r)
		case r == ';' && !quoted:
			if option := strings.TrimSpace(current.String()); option != "" {
				out = append(out, option)
			}
			current.Reset()
		default:
			current.WriteRune(r)
		}
	}
	if quoted {
		return nil, errors.New("unterminated option string")
	}
	if option := strings.TrimSpace(current.String()); option != "" {
		out = append(out, option)
	}
	return out, nil
}
