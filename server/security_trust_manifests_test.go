package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"antifox/security/keydist"
)

func TestTrustManifestDistribution(t *testing.T) {
	f := newRBACAuditFixture(t)
	manifestKey, manifestPub := newPolicyTestKey(t)
	_, policyPub := newPolicyTestKey(t)
	_, otherPub := newPolicyTestKey(t)
	t.Setenv("ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY", string(manifestPub))
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_trust_manifests WHERE submitted_by IN ($1,$2)`, f.admin.ID, f.viewer.ID)
	})
	policyKey, err := keydist.ParsePublicKeyPEM(policyPub)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := keydist.Fingerprint(policyKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := keydist.Build(
		[]keydist.Key{{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: string(policyPub)}},
		[]keydist.Bundle{{Digest: strings.Repeat("a", 64), PolicyID: "fixture", ExpiresAt: time.Now().Add(time.Hour)}},
		time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signature, err := keydist.Sign(raw, manifestKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := func(manifest string, sig []byte) string {
		t.Helper()
		body, err := json.Marshal(map[string]string{"manifest": manifest, "signature": base64.StdEncoding.EncodeToString(sig)})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const path = "/api/v1/security/policy-trust/manifests"
	if rec := f.send(http.MethodPost, path, f.viewT, payload(string(raw), signature)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer submission: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, payload(string(raw)+" ", signature)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered manifest: %d", rec.Code)
	}
	t.Setenv("ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY", string(otherPub))
	if rec := f.send(http.MethodPost, path, f.adminT, payload(string(raw), signature)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong pinned key: %d", rec.Code)
	}
	t.Setenv("ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY", string(manifestPub))
	rec := f.send(http.MethodPost, path, f.adminT, payload(string(raw), signature))
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"verified":true`) {
		t.Fatalf("submission: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, payload(string(raw), signature)); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate manifest: %d", rec.Code)
	}
	listed := f.send(http.MethodGet, path, f.viewT, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"verified":true`) ||
		!strings.Contains(listed.Body.String(), fingerprint) {
		t.Fatalf("listing: %d %s", listed.Code, listed.Body.String())
	}
	var audited int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE actor=$1 AND action='trust_manifest_recorded'`,
		f.admin.Username).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("manifest audit: %d %v", audited, err)
	}
	t.Setenv("ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY", "")
	if rec := f.send(http.MethodPost, path, f.adminT, payload(string(raw), signature)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing pinned key: %d", rec.Code)
	}
}
