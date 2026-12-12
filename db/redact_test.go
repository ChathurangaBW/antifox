package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestActivityJSONPrivacy(t *testing.T) {
	for _, in := range []string{
		`{"command":"MY_PASSWORD=syntheticValue run"}`,
		`{"nested":[{"token":"syntheticValue\"x"},{"Authorization":"Basic syntheticValue"}],"id":9007199254740993}`,
		`{"password":{"value":"syntheticValue"},"password":12345,"ok":true} `,
		`["secret=\"syntheticValue with spaces\"", "unrelated"]`,
		`{"api\u005fkey":"syntheticValue"}`,
	} {
		got := RedactSecrets(in)
		if !json.Valid([]byte(got)) || strings.Contains(got, "syntheticValue") ||
			!strings.Contains(got, "[REDACTED]") || RedactSecrets(got) != got {
			t.Fatal("invalid, incomplete or non-repeatable JSON redaction")
		}
		if strings.Contains(in, "9007199254740993") && !strings.Contains(got, "9007199254740993") {
			t.Fatal("unrelated number changed")
		}
	}
}

func TestPrefixedActivityPrivacy(t *testing.T) {
	if got := RedactSecrets(`before {"count":3} after {"token":"sample"} end`); got != `before {"count":3} after {"token":"[REDACTED]"} end` {
		t.Fatal("lost context surrounding JSON")
	}
	for _, summary := range []string{
		`Example {placeholder} {"api\u005fkey":"syntheticValue"}`,
		`Example {} {"authorization":"Bearer syntheticValue"}`,
		`Example {"authorization":"Bearer syntheticValue","note":"ok"}`,
		`Example {"note":"password=\"two words syntheticValue\"","id":42}`,
		`Example {"password":"two words syntheticValue…`,
		`Example {"api\u005fkey":"syntheticValue…`,
	} {
		got := RedactSecrets(summary)
		if strings.Contains(got, "syntheticValue") || !strings.Contains(got, "[REDACTED]") || RedactSecrets(got) != got {
			t.Fatal("prefixed summary leaked a value or changed on second pass")
		}
		if raw := strings.TrimPrefix(summary, "Example "); json.Valid([]byte(raw)) && !json.Valid([]byte(strings.TrimPrefix(got, "Example "))) {
			t.Fatal("prefixed JSON was corrupted")
		}
	}
}

func TestRedactSecrets(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			"sshpass password",
			`sshpass -p 'hunter2' ssh bob@10.0.0.5`,
			`sshpass -p [REDACTED] ssh bob@10.0.0.5`,
		},
		{
			"authorization header",
			`curl -H "Authorization: Bearer abc.def-123" https://example.com`,
			`curl -H "Authorization: Bearer [REDACTED]" https://example.com`,
		},
		{
			"env assignment with prefix",
			`MY_PASSWORD=hunter2 ./run.sh`,
			`MY_PASSWORD="[REDACTED]" ./run.sh`,
		},
		{
			"long flag",
			`tool --password hunter2 --target x`,
			`tool --password [REDACTED] --target x`,
		},
		{
			"json field",
			`{"api_key": "abc123", "target": "x"}`,
			`{"api_key": "[REDACTED]", "target": "x"}`,
		},
		{
			"curl basic auth",
			`curl -u admin:hunter2 https://example.com`,
			`curl -u [REDACTED] https://example.com`,
		},
		{
			"url userinfo",
			`git clone https://bob:hunter2@github.com/x/y`,
			`git clone https://bob:[REDACTED]@github.com/x/y`,
		},
		{
			"github token",
			`git clone https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/x/y`,
			`git clone https://[REDACTED]@github.com/x/y`,
		},
		{
			"private key block",
			"cat key.pem\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\ndone",
			"cat key.pem\n[REDACTED PRIVATE KEY]\ndone",
		},
		{
			"non-secret command preserved",
			`nmap -p- -sV 10.0.0.1 && ffuf -u https://x/FUZZ -w w`,
			`nmap -p- -sV 10.0.0.1 && ffuf -u https://x/FUZZ -w w`,
		},
		{
			"token metric name preserved",
			`cache_read_tokens=42 output_tokens=7`,
			`cache_read_tokens=42 output_tokens=7`,
		},
		{
			"password file argument preserved",
			`hydra -l admin -P pass.txt 10.0.0.5 ssh`,
			`hydra -l admin -P pass.txt 10.0.0.5 ssh`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := RedactSecrets(c.in); got != c.want {
				t.Fatalf("RedactSecrets(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
		})
	}
}
