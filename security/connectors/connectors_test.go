package connectors

import (
	"strings"
	"testing"
)

func TestParseCSV(t *testing.T) {
	body := `timestamp,host,severity,message,case
2026-01-02T03:04:05Z,node-a,high,control passed,tc-1
2026-01-02T03:05:05Z,node-b,low,control failed,tc-2
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "csv" || len(got.Records) != 2 {
		t.Fatalf("result: %+v", got)
	}
	first := got.Records[0]
	if first.Timestamp != "2026-01-02T03:04:05Z" || first.Host != "node-a" ||
		first.Severity != "high" || first.Message != "control passed" || first.Fields["case"] != "tc-1" {
		t.Fatalf("first record: %+v", first)
	}
}

func TestParseJSONL(t *testing.T) {
	body := `{"ts":"2026-01-02T03:04:05Z","host":"node-a","level":"warn","msg":"fixture","rule_id":7,"nested":{"ignored":true}}
{"message":"second","ok":true}
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "jsonl" || len(got.Records) != 2 {
		t.Fatalf("result: %+v", got)
	}
	first := got.Records[0]
	if first.Timestamp != "2026-01-02T03:04:05Z" || first.Host != "node-a" ||
		first.Severity != "warn" || first.Message != "fixture" || first.Fields["rule_id"] != "7" {
		t.Fatalf("first record: %+v", first)
	}
	if _, ok := first.Fields["nested"]; ok {
		t.Fatal("nested object was flattened")
	}
	if got.Records[1].Fields["ok"] != "true" {
		t.Fatalf("second record: %+v", got.Records[1])
	}
}

func TestParseSyslog(t *testing.T) {
	body := `<34>1 2026-01-02T03:04:05Z node-a app 123 ID47 - fixture message
<13>Dec 17 12:00:00 node-b sshd[42]: login fixture
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "syslog" || len(got.Records) != 2 {
		t.Fatalf("result: %+v", got)
	}
	if got.Records[0].Severity != "crit" || got.Records[0].Host != "node-a" ||
		got.Records[0].Fields["app"] != "app" || got.Records[0].Message != "fixture message" {
		t.Fatalf("rfc5424: %+v", got.Records[0])
	}
	if got.Records[1].Severity != "notice" || got.Records[1].Fields["pid"] != "42" ||
		got.Records[1].Message != "login fixture" {
		t.Fatalf("rfc3164: %+v", got.Records[1])
	}
}

func TestParseRejectsMalformedAndUnbounded(t *testing.T) {
	for name, body := range map[string]string{
		"empty": "",
		"invalid json": `{"ok":true}
not json`,
		"invalid syslog": "plain text without a priority",
		"bad priority":   `<999>Dec 17 12:00:00 host tag: msg`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatal("malformed evidence accepted")
			}
		})
	}
	var rows strings.Builder
	rows.WriteString("message\n")
	for i := 0; i <= MaxRecords; i++ {
		rows.WriteString("row\n")
	}
	if _, err := Parse([]byte(rows.String())); err == nil {
		t.Fatal("record limit not enforced")
	}
	if _, err := Parse([]byte("message\n" + strings.Repeat("x", MaxField+1) + "\n")); err == nil {
		t.Fatal("field limit not enforced")
	}
	if _, err := Parse([]byte(strings.Repeat("x", MaxBytes+1))); err == nil {
		t.Fatal("body limit not enforced")
	}
}
