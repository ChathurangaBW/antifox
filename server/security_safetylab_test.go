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
			ID             string `json:"id"`
			Version        int    `json:"version"`
			Status         string `json:"status"`
			ExpectedAction string `json:"expected_action"`
			ActualAction   string `json:"actual_action"`
			MinRisk        int    `json:"min_risk"`
			RiskScore      int    `json:"risk_score"`
		} `json:"outcomes"`
		Passed int `json:"passed"`
		Failed int `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Failed != 0 || result.Passed != 19 || len(result.Outcomes) != result.Passed {
		t.Fatalf("safety lab result: %+v", result)
	}
	for _, outcome := range result.Outcomes {
		if outcome.Status != "passed" || outcome.ID == "" || outcome.Version != 1 ||
			outcome.ExpectedAction != outcome.ActualAction || outcome.MinRisk <= 0 ||
			outcome.RiskScore < outcome.MinRisk {
			t.Fatalf("outcome: %+v", outcome)
		}
	}
}
