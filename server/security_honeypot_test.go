package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"antifox/db"
	"antifox/security/secretbox"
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

func TestAssetLinkedHoneypotReviewPersistsWithoutChangingGuard(t *testing.T) {
	f := newRBACAuditFixture(t)
	writer, err := f.m.pg.CreateRBACUser("rbac-audit-honeypot-writer-"+f.suffix,
		"", "fixture-hash", true, []string{db.RBACRoleSecurityOperator})
	if err != nil {
		t.Fatal(err)
	}
	writerToken, err := signJWT(f.jwtKey, writer.ID, writer.Username)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := f.m.pg.CreateRBACUser("rbac-audit-honeypot-approver-"+f.suffix,
		"", "fixture-hash", true, []string{db.RBACRoleApprover})
	if err != nil {
		t.Fatal(err)
	}
	approverToken, err := signJWT(f.jwtKey, approver.ID, approver.Username)
	if err != nil {
		t.Fatal(err)
	}
	domain := "decoy-review-" + f.suffix + ".example"
	var assetID int64
	if err := f.m.pg.QueryRow(`INSERT INTO assets(type,domain) VALUES ('root_domain',$1) RETURNING id`,
		domain).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM audit_logs WHERE action IN
			('asset_honeypot_assessed','asset_honeypot_reviewed') AND detail->>'asset_id'=$1`,
			fmt.Sprint(assetID))
		_, _ = f.m.pg.Exec(`DELETE FROM asset_honeypot_reviews WHERE asset_ref=$1`, assetID)
		_, _ = f.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	})
	path := fmt.Sprintf("/api/v1/security/honeypot/assets/%d/reviews", assetID)
	body := fmt.Sprintf(`{"host":%q,"products":["Cowrie SSH Honeypot"]}`, domain)
	if rec := f.send(http.MethodPost, path, f.viewT, body); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer recorded honeypot evidence: %d", rec.Code)
	}
	if rec := f.send(http.MethodGet, path, f.viewT, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer read asset-linked evidence: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, approverToken, body); rec.Code != http.StatusForbidden {
		t.Fatalf("approver imported sealed evidence without write permission: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, `{"open_ports":[0]}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid evidence was saved: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, body+`{"products":["unknown"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("concatenated evidence was saved: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/honeypot/assets/999999999/reviews",
		f.adminT, body); rec.Code != http.StatusNotFound {
		t.Fatalf("missing asset accepted: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, path, f.adminT, body)
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), domain) ||
		strings.Contains(rec.Body.String(), "enc:evidence:v1:") {
		t.Fatalf("review creation leaked evidence or failed: %d %s", rec.Code, rec.Body)
	}
	var review db.AssetHoneypotReview
	if err := json.Unmarshal(rec.Body.Bytes(), &review); err != nil || review.AssetID != assetID ||
		review.ActiveAssetID == nil || review.Score != 35 || review.Level != "medium" ||
		review.Status != "pending" || len(review.Signals) != 1 {
		t.Fatalf("linked review: %+v %v", review, err)
	}
	var sealed string
	if err := f.m.pg.QueryRow(`SELECT sealed_evidence FROM asset_honeypot_reviews WHERE id=$1`,
		review.ID).Scan(&sealed); err != nil || !strings.HasPrefix(sealed, "enc:evidence:v1:") ||
		strings.Contains(sealed, domain) {
		t.Fatalf("asset evidence not sealed at rest: %v", err)
	}
	read := fmt.Sprintf("/api/v1/security/honeypot/reviews/%d", review.ID)
	if rec := f.send(http.MethodGet, read, f.viewT, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer read sealed evidence: %d", rec.Code)
	}
	if rec := f.send(http.MethodGet, read, approverToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("approver read sealed evidence without write permission: %d", rec.Code)
	}
	if rec := f.send(http.MethodGet, read, writerToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("security operator could not read sealed evidence: %d", rec.Code)
	}
	if rec := f.send(http.MethodGet, path, f.adminT, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"status":"pending"`) ||
		strings.Contains(rec.Body.String(), domain) || strings.Contains(rec.Body.String(), sealed) {
		t.Fatalf("asset review list exposed raw content: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodGet, read, f.adminT, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), domain) || strings.Contains(rec.Body.String(), sealed) {
		t.Fatalf("authorized read did not verify sealed evidence: %d %s", rec.Code, rec.Body)
	}
	wrong, err := secretbox.LoadOrCreate(filepath.Join(t.TempDir(), "private"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.OpenEvidence(sealed); err == nil {
		t.Fatal("wrong instance key read asset-linked evidence")
	}
	originalBox := f.m.secretBox
	f.m.secretBox = wrong
	wrongRead := f.send(http.MethodGet, read, f.adminT, "")
	f.m.secretBox = originalBox
	if wrongRead.Code != http.StatusServiceUnavailable || strings.Contains(wrongRead.Body.String(), domain) {
		t.Fatalf("wrong-key API read failed open: %d %s", wrongRead.Code, wrongRead.Body)
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	persisted, savedSeal, err := reopened.ReadAssetHoneypotReview(review.ID)
	_ = reopened.Close()
	if err != nil || persisted == nil || persisted.EvidenceSHA != review.EvidenceSHA ||
		savedSeal != sealed {
		t.Fatalf("reopened DB lost evidence: %+v %v", persisted, err)
	}
	// The audit row and evidence must commit atomically. A connection-local
	// shadow table rejects only this action without changing public schema.
	f.m.pg.SetMaxOpenConns(1)
	if _, err := f.m.pg.Exec(`CREATE TEMP TABLE audit_logs (LIKE public.audit_logs INCLUDING DEFAULTS);
		ALTER TABLE audit_logs ADD CONSTRAINT fixture_reject_honeypot
		CHECK (action NOT IN ('asset_honeypot_assessed','asset_honeypot_reviewed'))`); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("evidence saved without audit: %d %s", rec.Code, rec.Body)
	}
	var count int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM asset_honeypot_reviews WHERE asset_ref=$1`,
		assetID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("failed audit did not roll back evidence: %d %v", count, err)
	}
	if _, err := f.m.pg.Exec(`DROP TABLE audit_logs`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE asset_honeypot_reviews SET evidence_sha256=$2 WHERE id=$1`,
		review.ID, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodGet, read, f.adminT, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("tampered digest accepted: %d", rec.Code)
	}
	if _, err := f.m.pg.Exec(`UPDATE asset_honeypot_reviews SET evidence_sha256=$2 WHERE id=$1`,
		review.ID, review.EvidenceSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE asset_honeypot_reviews SET score=5 WHERE id=$1`, review.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodGet, read, f.adminT, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("tampered score accepted: %d", rec.Code)
	}
	if _, err := f.m.pg.Exec(`UPDATE asset_honeypot_reviews SET score=35 WHERE id=$1`, review.ID); err != nil {
		t.Fatal(err)
	}
	reviewPath := read + "/review"
	if got := permissionForRequest(http.MethodPost, reviewPath); got != "security:approve" {
		t.Fatalf("review permission is %q, want security:approve", got)
	}
	if rec := f.send(http.MethodPost, reviewPath, f.viewT,
		`{"status":"confirmed","reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer reviewed assessment: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, reviewPath, writerToken,
		`{"status":"confirmed","reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("writer reviewed assessment without approval permission: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, reviewPath, f.adminT,
		`{"status":"confirmed","reason":"  "}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank review reason accepted: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, reviewPath, f.adminT,
		`{"status":"confirmed","reason":"fixture"}{"status":"dismissed"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("concatenated verdict accepted: %d", rec.Code)
	}
	if _, err := f.m.pg.Exec(`CREATE TEMP TABLE audit_logs (LIKE public.audit_logs INCLUDING DEFAULTS);
		ALTER TABLE audit_logs ADD CONSTRAINT fixture_reject_honeypot
		CHECK (action NOT IN ('asset_honeypot_assessed','asset_honeypot_reviewed'))`); err != nil {
		t.Fatal(err)
	}
	verdict := `{"status":"confirmed","reason":"verified local fixture"}`
	if rec := f.send(http.MethodPost, reviewPath, f.adminT, verdict); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("decision saved without audit: %d %s", rec.Code, rec.Body)
	}
	var state string
	if err := f.m.pg.QueryRow(`SELECT status FROM asset_honeypot_reviews WHERE id=$1`,
		review.ID).Scan(&state); err != nil || state != "pending" {
		t.Fatalf("failed audit did not roll back verdict: %s %v", state, err)
	}
	if _, err := f.m.pg.Exec(`DROP TABLE audit_logs`); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPost, reviewPath, approverToken,
		verdict); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"status":"confirmed"`) {
		t.Fatalf("review verdict: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPost, reviewPath, f.adminT,
		`{"status":"dismissed","reason":"overwrite"}`); rec.Code != http.StatusConflict {
		t.Fatalf("review verdict overwritten: %d", rec.Code)
	}
	if _, err := f.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
		t.Fatalf("linked review prevented normal asset deletion: %v", err)
	}
	if rec := f.send(http.MethodGet, path, f.adminT, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"status":"confirmed"`) ||
		!strings.Contains(rec.Body.String(), `"asset_id":`+fmt.Sprint(assetID)) ||
		strings.Contains(rec.Body.String(), `"active_asset_id"`) {
		t.Fatalf("historical asset review did not survive deletion: %d %s", rec.Code, rec.Body)
	}
	var audits int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE category='security'
		AND action IN ('asset_honeypot_assessed','asset_honeypot_reviewed')
		AND detail->>'asset_id'=$1`, fmt.Sprint(assetID)).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("asset review audit rows: %d %v", audits, err)
	}
}
