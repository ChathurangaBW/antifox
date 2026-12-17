// Package egress evaluates a bounded outbound host allowlist. It is a policy
// decision only: callers enforce it and no connection is made here.
package egress

import (
	"errors"
	"strconv"
	"strings"
)

const (
	// MaxPatterns bounds one allowlist.
	MaxPatterns = 256
	// MaxPatternLen bounds one entry.
	MaxPatternLen = 253
)

// Rules is an immutable allowlist snapshot. Disabled rules allow everything.
type Rules struct {
	Enabled  bool     `json:"enabled"`
	Patterns []string `json:"patterns"`
}

// Parse validates and normalizes patterns. Entries are exact hosts,
// "*.suffix" wildcards, or "*" for all hosts.
func Parse(enabled bool, patterns []string) (Rules, error) {
	if len(patterns) > MaxPatterns {
		return Rules{}, errors.New("too many allowlist entries")
	}
	rules := Rules{Enabled: enabled, Patterns: []string{}}
	seen := map[string]bool{}
	for _, raw := range patterns {
		pattern := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if pattern == "" {
			continue
		}
		if len(pattern) > MaxPatternLen || strings.ContainsAny(pattern, " /:@?#") {
			return Rules{}, errors.New("invalid allowlist entry")
		}
		if pattern != "*" {
			host := strings.TrimPrefix(pattern, "*.")
			if strings.Count(host, ".") == 0 && host != "localhost" {
				return Rules{}, errors.New("allowlist entry must be a hostname or wildcard")
			}
			if strings.Contains(host, "*") {
				return Rules{}, errors.New("wildcard is only allowed as a leading '*.'")
			}
		}
		if !seen[pattern] {
			seen[pattern] = true
			rules.Patterns = append(rules.Patterns, pattern)
		}
	}
	if enabled && len(rules.Patterns) == 0 {
		// Fail closed: an enabled empty list allows nothing.
		rules.Patterns = []string{}
	}
	return rules, nil
}

// Allowed reports whether host may be contacted under these rules.
func (r Rules) Allowed(host string) bool {
	if !r.Enabled {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.Count(host, ":") == 1 {
		if i := strings.LastIndexByte(host, ':'); i > 0 {
			if _, err := strconv.Atoi(host[i+1:]); err == nil {
				host = host[:i]
			}
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	for _, pattern := range r.Patterns {
		switch {
		case pattern == "*":
			return true
		case strings.HasPrefix(pattern, "*."):
			if strings.HasSuffix(host, pattern[1:]) && host != pattern[2:] {
				return true
			}
		case host == pattern:
			return true
		}
	}
	return false
}
