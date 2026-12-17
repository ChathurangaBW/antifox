package rules

import (
	"strings"
	"testing"
)

func TestParseSigma(t *testing.T) {
	body := `title: Suspicious Fixture
id: 11111111-1111-1111-1111-111111111111
status: test
level: high
tags: [attack.t1059, fixture]
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine: fixture
  condition: selection
---
title: Second Fixture
id: 22222222-2222-2222-2222-222222222222
level: low
detection:
  selection:
    Image: fixture
  condition: selection
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Engine != "sigma" || len(got.Rules) != 2 {
		t.Fatalf("result: %+v", got)
	}
	first := got.Rules[0]
	if first.Name != "Suspicious Fixture" || first.Severity != "high" ||
		first.Fields["logsource_product"] != "linux" || first.Fields["detection_keys"] != "2" ||
		len(first.Tags) != 2 {
		t.Fatalf("first rule: %+v", first)
	}
}

func TestParseYARA(t *testing.T) {
	body := `import "pe"

/* fixture rules */
rule Fixture_One : tag1 {
  meta:
    author = "fixture"
    description = "first"
  strings:
    $a = "fixture"
  condition:
    $a
}

rule Fixture_Two {
  meta:
    severity = "low"
  condition:
    true
}
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Engine != "yara" || len(got.Rules) != 2 {
		t.Fatalf("result: %+v", got)
	}
	if got.Rules[0].Name != "Fixture_One" || got.Rules[0].Fields["author"] != "fixture" ||
		got.Rules[1].Fields["severity"] != "low" {
		t.Fatalf("rules: %+v", got.Rules)
	}
}

func TestParseSuricata(t *testing.T) {
	body := `alert tcp any any -> any 80 (msg:"Fixture alert"; sid:1000001; rev:1; classtype:web-application-attack; metadata:created_at 2026_01_01;)
# fixture comment
drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"Multi \
line"; sid:1000002;)
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Engine != "suricata" || len(got.Rules) != 2 {
		t.Fatalf("result: %+v", got)
	}
	first := got.Rules[0]
	if first.Name != "Fixture alert" || first.ID != "1000001" || first.Action != "alert" ||
		first.Fields["classtype"] != "web-application-attack" || first.Fields["proto"] != "tcp" {
		t.Fatalf("first rule: %+v", first)
	}
	if got.Rules[1].Name != "Multi line" || got.Rules[1].Action != "drop" {
		t.Fatalf("continued rule: %+v", got.Rules[1])
	}
}

func TestParseRejectsMalformedAndUnbounded(t *testing.T) {
	cases := map[string]string{
		"empty":               "",
		"unknown format":      "plain text",
		"sigma missing title": "level: high\ndetection:\n  selection: {}\n",
		"sigma invalid yaml":  "title: [unclosed\ndetection:\n",
		"yara unterminated":   "rule Fixture {\n condition:\n  true\n",
		"yara junk":           "rule Fixture { condition: true }\nnot a comment\n",
		"yara duplicate":      "rule Fixture { condition: true }\nrule Fixture { condition: true }\n",
		"suricata header":     "alert tcp any any -> any 80 msg; sid:1;\n",
		"suricata quote":      `alert tcp any any -> any 80 (msg:"unterminated; sid:1;)`,
		"suricata duplicate":  "alert tcp any any -> any 80 (msg:\"a\"; sid:1;)\nalert tcp any any -> any 80 (msg:\"b\"; sid:1;)\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatal("malformed rule body accepted")
			}
		})
	}
	if _, err := Parse([]byte(strings.Repeat("x", MaxBytes+1))); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestYARABracesInsideStringsAndComments(t *testing.T) {
	body := `rule BraceFixture {
  meta:
    note = "literal { brace } in a string"
  strings:
    $a = "escaped \" quote { still a string }"
  condition:
    $a
    // line comment with { unbalanced
    /* block comment { with } braces */
}
`
	parsed, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("valid YARA rejected: %v", err)
	}
	if parsed.Engine != "yara" || len(parsed.Rules) != 1 {
		t.Fatalf("parsed: %+v", parsed)
	}
}
