package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"antifox/db"
	"antifox/guard"
)

func TestPolicyActivationRestrictsOnly(t *testing.T) {
	f := newRBACAuditFixture(t)
	key, pub := newPolicyTestKey(t)
	_, otherPub := newPolicyTestKey(t)
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pub))
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEYS", "")
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_policy_activations WHERE bundle_id IN
			(SELECT id FROM security_policy_bundles WHERE policy_id LIKE 'activation-%')`)
		_, _ = f.m.pg.Exec(`DELETE FROM security_policy_bundles WHERE policy_id LIKE 'activation-%'`)
	})
	submitBundle := func(policyID, match string, actions ...string) db.SecurityPolicyBundle {
		t.Helper()
		now := time.Now()
		policies := make([]any, 0, len(actions))
		for i, action := range actions {
			policies = append(policies, map[string]any{
				"id": fmt.Sprintf("p%d", i), "action": action, "match": match, "message": "fixture policy",
			})
		}
		raw, err := json.Marshal(map[string]any{
			"version": 1, "policy_id": policyID,
			"issued_at":  now.Add(-time.Hour).UTC().Format(time.RFC3339),
			"expires_at": now.Add(time.Hour).UTC().Format(time.RFC3339),
			"policies":   policies,
		})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]string{
			"bundle": string(raw), "signature": base64.StdEncoding.EncodeToString(signature),
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles", f.adminT, string(payload))
		if rec.Code != http.StatusCreated {
			t.Fatalf("submit bundle: %d %s", rec.Code, rec.Body)
		}
		var bundle db.SecurityPolicyBundle
		if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
			t.Fatal(err)
		}
		return bundle
	}
	first := submitBundle("activation-first-"+f.suffix, "activation-blocked", "allow", "deny")
	second := submitBundle("activation-second-"+f.suffix, "activation-other", "ask")
	firstPath := fmt.Sprintf("/api/v1/security/policy-bundles/%d/activate", first.ID)
	if rec := f.send(http.MethodPost, firstPath, f.viewT, `{"reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer activation: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, firstPath, f.adminT, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing reason: %d", rec.Code)
	}
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(otherPub))
	if rec := f.send(http.MethodPost, firstPath, f.adminT, `{"reason":"fixture"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("untrusted bundle activated: %d", rec.Code)
	}
	t.Setenv("ANTIFOX_POLICY_PUBLIC_KEY", string(pub))
	rec := f.send(http.MethodPost, firstPath, f.adminT, `{"reason":"fixture review"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activation: %d %s", rec.Code, rec.Body)
	}
	var activation db.SecurityPolicyActivation
	if err := json.Unmarshal(rec.Body.Bytes(), &activation); err != nil {
		t.Fatal(err)
	}
	if activation.PolicyCount != 1 || strings.Contains(string(activation.Policies), `"allow"`) {
		t.Fatalf("activation did not discard allow policies: %s", rec.Body)
	}
	policies := f.m.ActivatedPolicies()
	if len(policies) != 1 || policies[0].Action != "deny" {
		t.Fatalf("manager policies: %+v", policies)
	}
	g := guard.NewWithOptions(nil, guard.Options{ActivatedPolicies: policies})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash",
		[]byte(`{"command":"echo activation-blocked"}`)); !blocked {
		t.Fatal("activated deny was not enforced")
	}
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash",
		[]byte(`{"command":"echo unrelated"}`)); blocked {
		t.Fatal("non-matching call was blocked")
	}

	// A second activation supersedes the first.
	secondRec := f.send(http.MethodPost, fmt.Sprintf("/api/v1/security/policy-bundles/%d/activate", second.ID),
		f.adminT, `{"reason":"second review"}`)
	if secondRec.Code != http.StatusCreated {
		t.Fatalf("second activation: %d %s", secondRec.Code, secondRec.Body)
	}
	var firstStatus string
	if err := f.m.pg.QueryRow(`SELECT status FROM security_policy_activations WHERE id=$1`, activation.ID).
		Scan(&firstStatus); err != nil || firstStatus != "revoked" {
		t.Fatalf("first activation status: %q %v", firstStatus, err)
	}
	var secondActivation db.SecurityPolicyActivation
	if err := json.Unmarshal(secondRec.Body.Bytes(), &secondActivation); err != nil {
		t.Fatal(err)
	}
	revokePath := fmt.Sprintf("/api/v1/security/policy-activations/%d/revoke", secondActivation.ID)
	if rec := f.send(http.MethodPost, revokePath, f.viewT, `{"reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer revocation: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, revokePath, f.adminT, `{"reason":"fixture done"}`); rec.Code != http.StatusOK {
		t.Fatalf("revocation: %d %s", rec.Code, rec.Body)
	}
	if active, err := f.m.pg.ActiveSecurityPolicyActivation(); err != nil || active != nil {
		t.Fatalf("activation still active: %+v %v", active, err)
	}
	if listed := f.send(http.MethodGet, "/api/v1/security/policy-activations", f.viewT, ""); listed.Code != http.StatusOK ||
		!strings.Contains(listed.Body.String(), `"revoked"`) {
		t.Fatalf("activation listing: %d %s", listed.Code, listed.Body)
	}
	var activated, revoked int
	if err := f.m.pg.QueryRow(`SELECT
		count(*) FILTER (WHERE action='policy_activated'),
		count(*) FILTER (WHERE action='policy_activation_revoked')
		FROM audit_logs WHERE actor=$1`, f.admin.Username).Scan(&activated, &revoked); err != nil ||
		activated != 2 || revoked != 1 {
		t.Fatalf("activation audits: %d %d %v", activated, revoked, err)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/policy-bundles/999999/activate", f.adminT,
		`{"reason":"fixture"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("missing bundle: %d", rec.Code)
	}
}
