// Package intel parses bounded intelligence feed bodies into normalized
// indicators. Parsed values are quarantined for operator review: nothing in
// this package enables a detection, scheduler or tool.
package intel

import (
	"encoding/json"
	"errors"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
)

const (
	// MaxIndicators bounds one feed body so a hostile source cannot exhaust
	// memory or the review ledger.
	MaxIndicators = 10000
	// MaxValueLen matches the database column bound.
	MaxValueLen = 2048
)

// Indicator is one normalized, non-executable indicator value.
type Indicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

var (
	domainRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	hexRE    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	stixRE   = regexp.MustCompile(`([a-z][a-z0-9-]*):([A-Za-z0-9_.'-]+)\s*=\s*'([^']+)'`)
)

// Parse extracts indicators from a feed body. Valid JSON is treated as a
// STIX bundle/object, MISP event or array; anything else is parsed as a
// line-oriented IOC list. Unknown values are skipped, not executed.
func Parse(body []byte) ([]Indicator, error) {
	if len(body) == 0 {
		return nil, errors.New("empty feed")
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err == nil {
		return collectJSON(doc)
	}
	return parseText(string(body))
}

func collectJSON(doc any) ([]Indicator, error) {
	c := newCollector()
	switch v := doc.(type) {
	case map[string]any:
		switch {
		case v["objects"] != nil:
			for _, obj := range asArray(v["objects"]) {
				c.addSTIXObject(obj)
			}
		case v["Attribute"] != nil:
			for _, attr := range asArray(v["Attribute"]) {
				c.addMISP(attr)
			}
		default:
			c.addSTIXObject(v)
		}
	case []any:
		for _, entry := range v {
			switch e := entry.(type) {
			case string:
				c.add(e)
			case map[string]any:
				if e["type"] != nil && e["value"] != nil {
					c.addMISP(e)
				} else {
					c.addSTIXObject(e)
				}
			}
		}
	default:
		return nil, errors.New("unsupported feed document")
	}
	return c.result()
}

func asArray(v any) []any {
	a, _ := v.([]any)
	return a
}

func (c *collector) addSTIXObject(entry any) {
	obj, ok := entry.(map[string]any)
	if !ok {
		return
	}
	if pattern, ok := obj["pattern"].(string); ok {
		c.addPattern(pattern)
	}
	if value, ok := obj["value"].(string); ok {
		c.add(value)
	}
}

func (c *collector) addMISP(entry any) {
	attr, ok := entry.(map[string]any)
	if !ok {
		return
	}
	value, ok := attr["value"].(string)
	if !ok {
		return
	}
	// Composite MISP values such as "ip|port" keep the leading indicator.
	if i := strings.IndexByte(value, '|'); i > 0 {
		value = value[:i]
	}
	typ, _ := attr["type"].(string)
	typ = strings.ToLower(strings.SplitN(typ, "|", 2)[0])
	switch typ {
	case "ip-src", "ip-dst", "ip", "domain", "hostname", "url", "link", "uri",
		"md5", "sha1", "sha256", "email-src", "email-dst":
		c.add(value)
	}
}

func (c *collector) addPattern(pattern string) {
	for _, match := range stixRE.FindAllStringSubmatch(pattern, -1) {
		c.addTyped(match[1], match[2], match[3])
	}
}

func (c *collector) addTyped(object, property, value string) {
	kind, normalized, ok := classify(value)
	if !ok {
		return
	}
	switch object {
	case "ipv4-addr":
		ok = kind == "ipv4"
	case "ipv6-addr":
		ok = kind == "ipv6"
	case "domain-name":
		ok = kind == "domain"
	case "url":
		ok = kind == "url"
	case "email-addr":
		ok = kind == "email"
	case "file":
		ok = strings.Contains(property, "hash") && (kind == "md5" || kind == "sha1" || kind == "sha256")
	default:
		ok = false
	}
	if ok {
		c.push(kind, normalized)
	}
}

func parseText(body string) ([]Indicator, error) {
	c := newCollector()
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		c.addPattern(line)
		c.add(line)
		if i := strings.IndexAny(line, ",;\t "); i > 0 {
			c.add(line[:i])
		}
	}
	return c.result()
}

type collector struct {
	seen     map[string]struct{}
	out      []Indicator
	overflow bool
}

func newCollector() *collector {
	return &collector{seen: map[string]struct{}{}}
}

func (c *collector) add(raw string) {
	kind, value, ok := classify(raw)
	if ok {
		c.push(kind, value)
	}
}

func (c *collector) push(kind, value string) {
	key := kind + "\x00" + value
	if _, dup := c.seen[key]; dup {
		return
	}
	if len(c.out) >= MaxIndicators {
		c.overflow = true
		return
	}
	c.seen[key] = struct{}{}
	c.out = append(c.out, Indicator{Kind: kind, Value: value})
}

func (c *collector) result() ([]Indicator, error) {
	if c.overflow {
		return nil, errors.New("feed contains too many indicators")
	}
	return c.out, nil
}

var defang = strings.NewReplacer(
	"[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".",
	"[:]", ":", "[://]", "://",
	"hxxps", "https", "hxxp", "http",
)

// classify normalizes one value and reports its indicator kind. It never
// resolves, fetches or executes the value.
func classify(raw string) (kind, value string, ok bool) {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, `"'[](),`)
	v = defang.Replace(v)
	if v == "" || len(v) > MaxValueLen {
		return "", "", false
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return "url", v, true
	}
	if prefix, err := netip.ParsePrefix(v); err == nil {
		addr := prefix.Addr().Unmap()
		if addr.Is4() {
			return "ipv4", prefix.Masked().String(), true
		}
		return "ipv6", prefix.Masked().String(), true
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return "ipv4", addr.String(), true
		}
		return "ipv6", addr.String(), true
	}
	if hexRE.MatchString(v) {
		switch len(v) {
		case 32:
			return "md5", strings.ToLower(v), true
		case 40:
			return "sha1", strings.ToLower(v), true
		case 64:
			return "sha256", strings.ToLower(v), true
		}
	}
	if strings.Contains(v, "@") {
		if parsed, err := mail.ParseAddress(v); err == nil {
			return "email", strings.ToLower(parsed.Address), true
		}
	}
	domain := strings.TrimSuffix(lower, ".")
	if domainRE.MatchString(domain) && !strings.ContainsAny(domain, " /") {
		return "domain", domain, true
	}
	return "", "", false
}
