package policybundle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func keyFixture(t *testing.T) (*ecdsa.PrivateKey, []byte) {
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

func signFixture(t *testing.T, key *ecdsa.PrivateKey, raw []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func bundleFixture(t *testing.T, now time.Time, mutate func(map[string]any)) []byte {
	t.Helper()
	doc := map[string]any{
		"version":    1,
		"policy_id":  "fixture-policy",
		"issued_at":  now.Add(-time.Hour).UTC().Format(time.RFC3339),
		"expires_at": now.Add(time.Hour).UTC().Format(time.RFC3339),
		"policies": []any{
			map[string]any{"id": "deny-fixture", "action": "deny", "match": "tool_name == 'fixture-inert'", "message": "fixture only"},
			map[string]any{"id": "ask-fixture", "action": "ask", "match": "tool_input ~ 'inert'"},
		},
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyAcceptsSignedBundle(t *testing.T) {
	now := time.Now()
	key, pub := keyFixture(t)
	raw := bundleFixture(t, now, nil)
	got, err := Verify(raw, signFixture(t, key, raw), pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Bundle.PolicyID != "fixture-policy" || len(got.Bundle.Policies) != 2 ||
		len(got.Digest) != 64 || len(got.Signer) != 64 {
		t.Fatalf("verified: %+v", got)
	}
	if again, err := Verify(raw, signFixture(t, key, raw), pub, now); err != nil || again.Digest != got.Digest {
		t.Fatalf("digest not stable: %v", err)
	}
}

func TestVerifyAcceptsEd25519(t *testing.T) {
	now := time.Now()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw := bundleFixture(t, now, nil)
	if _, err := Verify(raw, ed25519.Sign(priv, raw), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), now); err != nil {
		t.Fatal(err)
	}
}

func TestParseTrustedKeysAndRotation(t *testing.T) {
	now := time.Now()
	oldKey, oldPub := keyFixture(t)
	newKey, newPub := keyFixture(t)
	raw := bundleFixture(t, now, nil)
	sigOld := signFixture(t, oldKey, raw)
	sigNew := signFixture(t, newKey, raw)
	both, err := ParseTrustedKeys(append(append([]byte{}, oldPub...), newPub...))
	if err != nil || len(both) != 2 {
		t.Fatalf("rotation set: %d %v", len(both), err)
	}
	// Both keys verify during the rotation window.
	for i, sig := range [][]byte{sigOld, sigNew} {
		got, err := VerifyWithKeys(raw, sig, both, now)
		if err != nil || got.Signer != both[i].Fingerprint {
			t.Fatalf("rotation key %d: %v", i, err)
		}
	}
	// After removing the old key only the new signature verifies.
	current, err := ParseTrustedKeys(newPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithKeys(raw, sigOld, current, now); err == nil {
		t.Fatal("retired key still verified")
	}
	if _, err := VerifyWithKeys(raw, sigNew, current, now); err != nil {
		t.Fatal(err)
	}
	// Duplicate blocks collapse to one fingerprint.
	duplicate, err := ParseTrustedKeys(append(append([]byte{}, newPub...), newPub...))
	if err != nil || len(duplicate) != 1 {
		t.Fatalf("duplicate keys: %d %v", len(duplicate), err)
	}
	for _, invalid := range [][]byte{nil, []byte("not a key"), append(append([]byte{}, newPub...), []byte("trailing")...)} {
		if _, err := ParseTrustedKeys(invalid); err == nil {
			t.Fatalf("invalid key material accepted: %q", invalid)
		}
	}
}

func TestVerifyRejectsInvalidBundles(t *testing.T) {
	now := time.Now()
	key, pub := keyFixture(t)
	_, otherPub := keyFixture(t)
	valid := bundleFixture(t, now, nil)
	cases := []struct {
		name string
		raw  []byte
		pub  []byte
	}{
		{"wrong key", valid, otherPub},
		{"expired", bundleFixture(t, now.Add(-2*time.Hour), nil), pub},
		{"unsupported version", bundleFixture(t, now, func(m map[string]any) { m["version"] = 2 }), pub},
		{"unknown field", bundleFixture(t, now, func(m map[string]any) { m["unexpected"] = true }), pub},
		{"duplicate key", []byte(fmt.Sprintf(`{"version":1,"version":1,"policy_id":"x","issued_at":%q,"expires_at":%q,"policies":[]}`,
			now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))), pub},
		{"trailing data", append(append([]byte{}, valid...), []byte(`{}`)...), pub},
		{"empty policies", bundleFixture(t, now, func(m map[string]any) { m["policies"] = []any{} }), pub},
		{"bad action", bundleFixture(t, now, func(m map[string]any) {
			m["policies"] = []any{map[string]any{"id": "x", "action": "run", "match": "m"}}
		}), pub},
		{"duplicate policy id", bundleFixture(t, now, func(m map[string]any) {
			m["policies"] = []any{
				map[string]any{"id": "x", "action": "deny", "match": "m"},
				map[string]any{"id": "x", "action": "allow", "match": "m"},
			}
		}), pub},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(tc.raw, signFixture(t, key, tc.raw), tc.pub, now); err == nil {
				t.Fatal("invalid bundle accepted")
			}
		})
	}
	if _, err := Verify(valid, signFixture(t, key, valid), pub, now); err != nil {
		t.Fatalf("control bundle failed: %v", err)
	}
	// A signature over different bytes must not validate whitespace-altered content.
	if _, err := Verify(append(append([]byte{}, valid...), ' '), signFixture(t, key, valid), pub, now); err == nil {
		t.Fatal("altered bytes accepted")
	}
	if _, err := Verify([]byte(strings.Repeat("x", MaxSize+1)), []byte("sig"), pub, now); err == nil {
		t.Fatal("oversized bundle accepted")
	}
}

func TestVerifyRejectsMissingInputs(t *testing.T) {
	now := time.Now()
	key, pub := keyFixture(t)
	raw := bundleFixture(t, now, nil)
	signature := signFixture(t, key, raw)
	if _, err := Verify(nil, signature, pub, now); err == nil {
		t.Fatal("empty bundle accepted")
	}
	if _, err := Verify(raw, nil, pub, now); err == nil {
		t.Fatal("missing signature accepted")
	}
	if _, err := Verify(raw, signature, nil, now); err == nil {
		t.Fatal("missing trusted key accepted")
	}
	if _, err := VerifyWithKeys(raw, signature, nil, now); err == nil {
		t.Fatal("empty key set accepted")
	}
	tooMany := make([]TrustedKey, MaxTrustedKeys+1)
	if _, err := VerifyWithKeys(raw, signature, tooMany, now); err == nil {
		t.Fatal("oversized key set accepted")
	}
	if _, err := VerifyWithKeys(make([]byte, MaxSize+1), signature, []TrustedKey{{key: &key.PublicKey}}, now); err == nil {
		t.Fatal("oversized bundle accepted")
	}
}
