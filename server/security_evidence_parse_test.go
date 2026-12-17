package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestEvidenceConnectorEndpoint(t *testing.T) {
	f := newRBACAuditFixture(t)
	const path = "/api/v1/security/validation/evidence/parse"
	payload := func(content string) string {
		raw, err := json.Marshal(map[string]string{"content": content})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if rec := f.send(http.MethodPost, path, f.viewT, payload("message\nfixture\n")); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer parse: %d", rec.Code)
	}
	for _, tc := range []struct {
		name, content, format string
		records               int
	}{
		{"csv", "host,severity,message\nnode-a,high,fixture\n", "csv", 1},
		{"jsonl", `{"host":"node-a","level":"warn","msg":"fixture"}` + "\n", "jsonl", 1},
		{"syslog", "<13>Dec 17 12:00:00 node-a sshd[1]: fixture\n", "syslog", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.send(http.MethodPost, path, f.adminT, payload(tc.content))
			if rec.Code != http.StatusOK {
				t.Fatalf("parse: %d %s", rec.Code, rec.Body)
			}
			var result struct {
				Format  string `json:"format"`
				Records []struct {
					Message string `json:"message"`
				} `json:"records"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil ||
				result.Format != tc.format || len(result.Records) != tc.records ||
				result.Records[0].Message == "" {
				t.Fatalf("result: %s %v", rec.Body, err)
			}
		})
	}
	if rec := f.send(http.MethodPost, path, f.adminT, payload("not an evidence line")); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed evidence: %d", rec.Code)
	}
}
