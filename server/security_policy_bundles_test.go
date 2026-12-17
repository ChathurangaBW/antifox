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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"antifox/db"
	"antifox/security/policybundle"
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

func newPolicyTestKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestPolicyKeyRotation(t *testing.T) {
	f := newRBACAuditFixture(t)
	oldKey, oldPub := newPolicyTestKey(t)
	newKey, newPub := newPolicyTestKey(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_policy_bundles WHERE policy_id LIKE 'rotation-%'`)
	})
	makeBundle := func(policyID string) []byte {
		now := time.Now()
		raw, err := json.Marshal(map[string]any{
			"version":    1,
			"policy_id":  policyID,
			"issued_at":  now.Add(-time.Hour).UTC().Format(time.RFC3339),
			"expires_at": now.Add(time.Hour).UTC().Format(time.RFC3339),
			"policies":   []any{map[string]any{"id": "p1", "action": "deny", "match": "fixture"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	submit := func(raw []byte, key *ecdsa.PrivateKey) *httptest.ResponseRecorder {
		t.Helper()
		sum := sha256.Sum256(raw)
		signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]any{"bundle": string(raw), "signature": base64.StdEncoding.EncodeToString(signature)})
		if err != nil {
			t.Fatal(err)
		}
		return f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(payload))
	}
	fingerprint := func(pub []byte) string {
		t.Helper()
		keys, err := policybundle.ParseTrustedKeys(pub)
		if err != nil {
			t.Fatal(err)
		}
		return keys[0].Fingerprint
	}
	oldBundle := makeBundle("rotation-old-" + f.suffix)
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(oldPub))
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", "")
	if rec := submit(oldBundle, oldKey); rec.Code != http.StatusCreated {
		t.Fatalf("old key submit: %d %s", rec.Code, rec.Body)
	}
	// Rotation window: both keys trusted, listed by fingerprint only.
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", string(oldPub)+string(newPub))
	keys := f.send(http.MethodGet, "/api/v1/security/policy-keys", f.viewT, "")
	if keys.Code != http.StatusOK || strings.Contains(keys.Body.String(), "BEGIN PUBLIC KEY") ||
		!strings.Contains(keys.Body.String(), fingerprint(oldPub)) ||
		!strings.Contains(keys.Body.String(), fingerprint(newPub)) {
		t.Fatalf("key listing: %d %s", keys.Code, keys.Body.String())
	}
	if rec := submit(oldBundle, oldKey); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate during rotation: %d", rec.Code)
	}
	newBundle := makeBundle("rotation-new-" + f.suffix)
	rec := submit(newBundle, newKey)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), fingerprint(newPub)) {
		t.Fatalf("new key submit: %d %s", rec.Code, rec.Body)
	}
	// Retire the old key: its signatures are rejected, the new key still works.
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", string(newPub))
	retiredBundle := makeBundle("rotation-retired-" + f.suffix)
	if rec := submit(retiredBundle, oldKey); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("retired key submit: %d", rec.Code)
	}
	if rec := submit(makeBundle("rotation-current-"+f.suffix), newKey); rec.Code != http.StatusCreated {
		t.Fatalf("current key submit: %d %s", rec.Code, rec.Body)
	}
}

func TestPolicyKeysReportConfigurationState(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", "")
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", "")
	unconfigured := f.send(http.MethodGet, "/api/v1/security/policy-keys", f.viewT, "")
	if unconfigured.Code != http.StatusOK || !strings.Contains(unconfigured.Body.String(), `"configured":false`) {
		t.Fatalf("unconfigured: %d %s", unconfigured.Code, unconfigured.Body)
	}
	if strings.Contains(unconfigured.Body.String(), "BEGIN PUBLIC KEY") {
		t.Fatal("public key material leaked in the empty state")
	}
	_, pub := newPolicyTestKey(t)
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pub))
	configured := f.send(http.MethodGet, "/api/v1/security/policy-keys", f.viewT, "")
	if configured.Code != http.StatusOK || !strings.Contains(configured.Body.String(), `"configured":true`) {
		t.Fatalf("configured: %d %s", configured.Code, configured.Body)
	}
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", "not a public key")
	if invalid := f.send(http.MethodGet, "/api/v1/security/policy-keys", f.viewT, ""); invalid.Code != http.StatusServiceUnavailable {
		t.Fatalf("invalid key must stay a service error: %d %s", invalid.Code, invalid.Body)
	}
}

func TestPolicyTrustPreflight(t *testing.T) {
	f := newRBACAuditFixture(t)
	keyA, pubA := newPolicyTestKey(t)
	_, pubB := newPolicyTestKey(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_policy_bundles WHERE policy_id LIKE 'preflight-%'`)
	})
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pubA))
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", "")
	now := time.Now()
	raw, err := json.Marshal(map[string]any{
		"version":    1,
		"policy_id":  "preflight-" + f.suffix,
		"issued_at":  now.Add(-time.Hour).UTC().Format(time.RFC3339),
		"expires_at": now.Add(time.Hour).UTC().Format(time.RFC3339),
		"policies": []any{
			map[string]any{"id": "allow-fixture", "action": "allow", "match": "fixture"},
			map[string]any{"id": "deny-fixture", "action": "deny", "match": "fixture"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	signature, err := ecdsa.SignASN1(rand.Reader, keyA, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"bundle": string(raw), "signature": base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		t.Fatal(err)
	}
	rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(payload))
	if rec.Code != http.StatusCreated {
		t.Fatalf("submit: %d %s", rec.Code, rec.Body)
	}
	var bundle db.SecurityPolicyBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	trustPath := fmt.Sprintf("/api/v1/security/policy-bundles/%d/trust", bundle.ID)
	readTrust := func() (trusted, signatureValid, signerTrusted, expired bool, allow int, reason string) {
		t.Helper()
		rec := f.send(http.MethodGet, trustPath, f.viewT, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("trust: %d %s", rec.Code, rec.Body)
		}
		var report struct {
			Trusted        bool   `json:"trusted"`
			SignatureValid bool   `json:"signature_valid"`
			SignerTrusted  bool   `json:"signer_trusted"`
			Expired        bool   `json:"expired"`
			AllowPolicies  int    `json:"allow_policies"`
			Reason         string `json:"reason"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report.Trusted, report.SignatureValid, report.SignerTrusted, report.Expired, report.AllowPolicies, report.Reason
	}
	if trusted, valid, signer, expired, allow, _ := readTrust(); !trusted || !valid || !signer || expired || allow != 1 {
		t.Fatalf("trusted preflight: %t %t %t %t allow=%d", trusted, valid, signer, expired, allow)
	}
	// Rotating the signer away invalidates the stored signature check.
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pubB))
	if trusted, valid, signer, _, _, reason := readTrust(); trusted || valid || signer || reason == "" {
		t.Fatalf("rotated preflight: %t %t %t %q", trusted, valid, signer, reason)
	}
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pubA))
	if _, err := f.m.pg.Exec(`UPDATE security_policy_bundles SET expires_at=now()-interval '1 hour' WHERE id=$1`, bundle.ID); err != nil {
		t.Fatal(err)
	}
	if trusted, _, _, expired, _, _ := readTrust(); trusted || !expired {
		t.Fatalf("expired preflight: trusted=%t expired=%t", trusted, expired)
	}
	if _, err := f.m.pg.Exec(`UPDATE security_policy_bundles SET expires_at=now()+interval '1 hour',
		raw_bundle_exact='{"version":1}' WHERE id=$1`, bundle.ID); err != nil {
		t.Fatal(err)
	}
	if _, valid, _, _, _, _ := readTrust(); valid {
		t.Fatal("tampered stored bundle verified")
	}
	if rec := f.send(http.MethodGet, "/api/v1/security/policy-bundles/999999/trust", f.viewT, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing bundle: %d", rec.Code)
	}
}
