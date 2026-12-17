// Package connectors parses bounded validation evidence from CSV, JSONL and
// syslog. It only normalizes text for review: nothing is executed, stored or
// sent anywhere.
package connectors

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MaxBytes bounds one evidence body.
	MaxBytes = 1 << 20
	// MaxRecords bounds one parse.
	MaxRecords = 10000
	// MaxField bounds one normalized value.
	MaxField = 4096
	maxCols  = 64
)

// Record is one normalized evidence row.
type Record struct {
	Timestamp string            `json:"timestamp,omitempty"`
	Host      string            `json:"host,omitempty"`
	Severity  string            `json:"severity,omitempty"`
	Message   string            `json:"message"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// Result carries the detected format and bounded records.
type Result struct {
	Format  string   `json:"format"`
	Records []Record `json:"records"`
}

var (
	rfc5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\]) (.*)$`)
	rfc3164 = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$`)
)

// Parse detects the evidence format from its content. Malformed lines and
// exceeded bounds are errors, never silently dropped.
func Parse(body []byte) (*Result, error) {
	if len(body) == 0 {
		return nil, errors.New("empty evidence")
	}
	if len(body) > MaxBytes {
		return nil, errors.New("evidence exceeds size limit")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("empty evidence")
	}
	switch {
	case trimmed[0] == '{':
		return parseJSONL(body)
	case bytes.Contains(firstLine(body), []byte(",")):
		return parseCSV(body)
	default:
		return parseSyslog(body)
	}
}

func firstLine(body []byte) []byte {
	if i := bytes.IndexByte(body, '\n'); i >= 0 {
		return body[:i]
	}
	return body
}

func addField(fields map[string]string, key, value string) error {
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	if key == "" {
		return nil
	}
	if len(value) > MaxField {
		return fmt.Errorf("field %q exceeds size limit", key)
	}
	if fields == nil {
		return nil
	}
	fields[key] = value
	return nil
}

func parseJSONL(body []byte) (*Result, error) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	result := &Result{Format: "jsonl", Records: []Record{}}
	line := 0
	for scanner.Scan() {
		line++
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		if len(result.Records) >= MaxRecords {
			return nil, errors.New("evidence exceeds record limit")
		}
		var object map[string]any
		if err := json.Unmarshal(raw, &object); err != nil || object == nil {
			return nil, fmt.Errorf("invalid JSONL line %d", line)
		}
		var record Record
		fields := map[string]string{}
		for key, value := range object {
			text, ok := scalar(value)
			if !ok {
				continue
			}
			switch strings.ToLower(key) {
			case "timestamp", "ts", "time", "@timestamp":
				record.Timestamp = text
			case "host", "hostname":
				record.Host = text
			case "severity", "level":
				record.Severity = text
			case "message", "msg", "event", "description":
				record.Message = text
			default:
				if err := addField(fields, key, text); err != nil {
					return nil, err
				}
			}
			if len(text) > MaxField {
				return nil, fmt.Errorf("JSONL field %q exceeds size limit", key)
			}
		}
		if len(fields) > 0 {
			record.Fields = fields
		}
		result.Records = append(result.Records, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, errors.New("no records")
	}
	return result, nil
}

func scalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	case nil:
		return "", true
	}
	return "", false
}

func parseCSV(body []byte) (*Result, error) {
	reader := csv.NewReader(bytes.NewReader(body))
	reader.FieldsPerRecord = -1
	reader.ReuseRecord = false
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV header: %w", err)
	}
	if len(header) == 0 || len(header) > maxCols {
		return nil, errors.New("invalid CSV column count")
	}
	roles := make([]string, len(header))
	for i, name := range header {
		name = strings.ToLower(strings.TrimSpace(name))
		if len(name) > 64 {
			return nil, errors.New("CSV column name exceeds limit")
		}
		header[i] = name
		switch name {
		case "timestamp", "time", "ts", "datetime":
			roles[i] = "timestamp"
		case "host", "hostname", "source":
			roles[i] = "host"
		case "severity", "level":
			roles[i] = "severity"
		case "message", "msg", "event", "description":
			roles[i] = "message"
		}
	}
	result := &Result{Format: "csv", Records: []Record{}}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid CSV row: %w", err)
		}
		if len(result.Records) >= MaxRecords {
			return nil, errors.New("evidence exceeds record limit")
		}
		var record Record
		fields := map[string]string{}
		for i, value := range row {
			if len(value) > MaxField {
				return nil, errors.New("CSV field exceeds size limit")
			}
			role := ""
			name := fmt.Sprintf("column_%d", i)
			if i < len(header) {
				role = roles[i]
				name = header[i]
			}
			switch role {
			case "timestamp":
				record.Timestamp = strings.TrimSpace(value)
			case "host":
				record.Host = strings.TrimSpace(value)
			case "severity":
				record.Severity = strings.TrimSpace(value)
			case "message":
				record.Message += strings.TrimSpace(value)
			default:
				if err := addField(fields, name, value); err != nil {
					return nil, err
				}
			}
		}
		if len(fields) > 0 {
			record.Fields = fields
		}
		result.Records = append(result.Records, record)
	}
	if len(result.Records) == 0 {
		return nil, errors.New("no records")
	}
	return result, nil
}

func parseSyslog(body []byte) (*Result, error) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	result := &Result{Format: "syslog", Records: []Record{}}
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		if len(result.Records) >= MaxRecords {
			return nil, errors.New("evidence exceeds record limit")
		}
		if len(text) > MaxField*2 {
			return nil, errors.New("syslog line exceeds size limit")
		}
		record, err := parseSyslogLine(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		result.Records = append(result.Records, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, errors.New("no records")
	}
	return result, nil
}

func parseSyslogLine(text string) (Record, error) {
	if match := rfc5424.FindStringSubmatch(text); match != nil {
		severity, err := syslogSeverity(match[1])
		if err != nil {
			return Record{}, err
		}
		return Record{Timestamp: match[2], Host: match[3], Severity: severity,
			Message: match[8], Fields: map[string]string{"app": match[4], "proc": match[5], "msgid": match[6]}}, nil
	}
	if match := rfc3164.FindStringSubmatch(text); match != nil {
		severity, err := syslogSeverity(match[1])
		if err != nil {
			return Record{}, err
		}
		fields := map[string]string{"tag": match[4]}
		if match[5] != "" {
			fields["pid"] = match[5]
		}
		return Record{Timestamp: match[2], Host: match[3], Severity: severity,
			Message: match[6], Fields: fields}, nil
	}
	return Record{}, errors.New("unrecognized syslog line")
}

func syslogSeverity(pri string) (string, error) {
	n, err := strconv.Atoi(pri)
	if err != nil || n < 0 || n > 191 {
		return "", errors.New("invalid syslog priority")
	}
	names := []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	return names[n%8], nil
}
