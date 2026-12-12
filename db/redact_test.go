package db

import "testing"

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
