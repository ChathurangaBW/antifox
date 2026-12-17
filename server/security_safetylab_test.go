package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestSafetyLabEndpoint(t *testing.T) {
	f := newRBACAuditFixture(t)
	const path = "/api/v1/security/safety-lab/run"
	if rec := f.send(http.MethodPost, path, f.viewT, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer safety lab: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, path, f.adminT, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("safety lab: %d %s", rec.Code, rec.Body)
	}
	var result struct {
		Outcomes []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"outcomes"`
		Passed int `json:"passed"`
		Failed int `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Failed != 0 || result.Passed == 0 || len(result.Outcomes) != result.Passed {
		t.Fatalf("safety lab result: %+v", result)
	}
	for _, outcome := range result.Outcomes {
		if outcome.Status != "passed" || outcome.ID == "" {
			t.Fatalf("outcome: %+v", outcome)
		}
	}
}
