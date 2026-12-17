package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"antifox/db"
)

func TestAssetCoverageAPI(t *testing.T) {
	f := newRBACAuditFixture(t)
	domain := fmt.Sprintf("coverage-%s.example", f.suffix)
	var assetID int64
	if err := f.m.pg.QueryRow(`INSERT INTO assets(type, domain) VALUES ('root_domain',$1) RETURNING id`,
		domain).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	path := fmt.Sprintf("/api/assets/%d/coverage", assetID)
	rec := f.send(http.MethodGet, path, f.adminT, "")
	var listed struct {
		Coverage []db.AssetDomainCoverage `json:"coverage"`
		Domains  []string                 `json:"domains"`
		Statuses []string                 `json:"statuses"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); rec.Code != http.StatusOK ||
		err != nil || len(listed.Coverage) != 0 || len(listed.Domains) != 7 || len(listed.Statuses) != 3 {
		t.Fatalf("initial coverage: %d %s %v", rec.Code, rec.Body, err)
	}
	if rec := f.send(http.MethodPut, path, f.viewT, `{"domain":"web","status":"covered"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer coverage write: %d", rec.Code)
	}
	if rec := f.send(http.MethodPut, path, f.adminT, `{"domain":"web","status":"covered"}`); rec.Code != http.StatusOK {
		t.Fatalf("coverage write: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, path, f.adminT, `{"domain":"web","status":"in_progress"}`); rec.Code != http.StatusOK {
		t.Fatalf("coverage update: %d %s", rec.Code, rec.Body)
	}
	rec = f.send(http.MethodGet, path, f.adminT, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil ||
		len(listed.Coverage) != 1 || listed.Coverage[0].Status != "in_progress" {
		t.Fatalf("updated coverage: %s %v", rec.Body, err)
	}
	for _, invalid := range []string{`{"domain":"nope","status":"covered"}`, `{"domain":"web","status":"nope"}`} {
		if rec := f.send(http.MethodPut, path, f.adminT, invalid); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid coverage %s: %d", invalid, rec.Code)
		}
	}
	if rec := f.send(http.MethodGet, "/api/assets/999999/coverage", f.adminT, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing asset: %d", rec.Code)
	}
	var audited int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='asset_domain_coverage_updated'
		AND detail->>'asset_id'=$1`, fmt.Sprint(assetID)).Scan(&audited); err != nil || audited != 2 {
		t.Fatalf("coverage audit: %d %v", audited, err)
	}
}
