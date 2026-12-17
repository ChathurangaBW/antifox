package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"antifox/db"
)

func TestSignedPolicyBundleReview(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_policy_bundles WHERE submitted_by IN ($1,$2)`, f.admin.ID, f.viewer.ID)
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))

	now := time.Now()
	raw, err := json.Marshal(map[string]any{
		"version":    1,
		"policy_id":  "fixture-signed-policy",
		"issued_at":  now.Add(-time.Hour).UTC().Format(time.RFC3339),
		"expires_at": now.Add(time.Hour).UTC().Format(time.RFC3339),
		"policies": []any{
			map[string]any{"id": "deny-inert", "action": "deny", "match": "tool_name == 'inert'"},
			map[string]any{"id": "ask-inert", "action": "ask", "match": "tool_input ~ 'inert'"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	submission, err := json.Marshal(map[string]any{
		"bundle": string(raw), "signature": base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	// An audit failure must roll back the review record.
	restore := blockAuditCategory(t, f.m, "security")
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(submission)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unaudited submission accepted: %d %s", rec.Code, rec.Body)
	}
	var count int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM security_policy_bundles WHERE policy_id='fixture-signed-policy'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed-audit bundle persisted: %d %v", count, err)
	}
	restore()

	rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(submission))
	if rec.Code != http.StatusCreated {
		t.Fatalf("submit: %d %s", rec.Code, rec.Body)
	}
	var recorded db.SecurityPolicyBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &recorded); err != nil {
		t.Fatal(err)
	}
	wantDigest := hex.EncodeToString(sum[:])
	if recorded.Digest != wantDigest || recorded.PolicyCount != 2 || recorded.Status != "quarantine" ||
		recorded.PolicyID != "fixture-signed-policy" || recorded.Version != 1 {
		t.Fatalf("recorded bundle: %+v", recorded)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(submission)); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate submission: %d", rec.Code)
	}
	tampered, err := json.Marshal(map[string]any{
		"bundle": string(raw) + " ", "signature": base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(tampered)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered bundle: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.viewT, string(submission)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer submission: %d", rec.Code)
	}
	listed := f.send(http.MethodGet, "/api/v1/security/policy-bundles", f.viewT, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "fixture-signed-policy") ||
		!strings.Contains(listed.Body.String(), wantDigest) {
		t.Fatalf("list: %d %s", listed.Code, listed.Body.String())
	}
	var audited int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE actor=$1
		AND action='policy_bundle_submitted' AND detail->>'digest'=$2`, f.admin.Username, wantDigest).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("bundle audit: %d %v", audited, err)
	}
	// Without a configured key the endpoint fails closed.
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", "")
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(submission)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing key: %d", rec.Code)
	}
}
