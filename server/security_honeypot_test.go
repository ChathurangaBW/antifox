package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestHoneypotAssessmentEndpoint(t *testing.T) {
	f := newRBACAuditFixture(t)
	const path = "/api/v1/security/honeypot/assessment"
	payload := func(v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if rec := f.send(http.MethodPost, path, f.viewT, payload(map[string]any{"products": []string{"cowrie"}})); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer assessment: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, path, f.adminT, payload(map[string]any{
		"host": "fixture.example", "products": []string{"Cowrie SSH Honeypot"},
	}))
	if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("assessment: %d %s", rec.Code, rec.Body)
	}
	var assessment struct {
		Score   int      `json:"score"`
		Level   string   `json:"level"`
		Signals []string `json:"signals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &assessment); err != nil ||
		assessment.Score != 35 || assessment.Level != "medium" || len(assessment.Signals) == 0 {
		t.Fatalf("assessment body: %s %v", rec.Body, err)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, `{bad json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed evidence: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, payload(map[string]any{"open_ports": []int{0}})); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid evidence: %d", rec.Code)
	}
}
