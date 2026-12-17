package keydist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func keyFixture(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), fingerprint
}

func TestBuildParseSignVerify(t *testing.T) {
	key, pub, fingerprint := keyFixture(t)
	now := time.Now().UTC()
	raw, err := Build(
		[]Key{{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: pub}},
		[]Bundle{{Digest: strings.Repeat("a", 64), PolicyID: "fixture", ExpiresAt: now.Add(time.Hour)}},
		now)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Parse(raw)
	if err != nil || len(manifest.Keys) != 1 || len(manifest.Bundles) != 1 {
		t.Fatalf("parse: %+v %v", manifest, err)
	}
	signature, err := Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(raw, signature, &key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := Verify(append(append([]byte{}, raw...), ' '), signature, &key.PublicKey); err == nil {
		t.Fatal("altered manifest verified")
	}
	other, _, _ := keyFixture(t)
	if err := Verify(raw, signature, &other.PublicKey); err == nil {
		t.Fatal("wrong pinned key verified")
	}
	if _, err := Sign(raw, nil); err == nil {
		t.Fatal("nil signing key accepted")
	}
	if err := Verify(raw, nil, &key.PublicKey); err == nil {
		t.Fatal("empty signature accepted")
	}
}

func TestManifestValidation(t *testing.T) {
	_, pub, fingerprint := keyFixture(t)
	now := time.Now().UTC()
	bundle := Bundle{Digest: strings.Repeat("b", 64), PolicyID: "p", ExpiresAt: now}
	if _, err := Build([]Key{{Fingerprint: strings.Repeat("0", 64), Algorithm: "ecdsa", PublicKeyPEM: pub}}, nil, now); err == nil {
		t.Fatal("fingerprint mismatch accepted")
	}
	if _, err := Build([]Key{{Fingerprint: fingerprint, Algorithm: "rsa", PublicKeyPEM: pub}}, nil, now); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
	if _, err := Build([]Key{
		{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: pub},
		{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: pub},
	}, nil, now); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := Build([]Key{{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: pub}},
		[]Bundle{bundle, bundle}, now); err == nil {
		t.Fatal("duplicate bundle accepted")
	}
	valid, err := Build([]Key{{Fingerprint: fingerprint, Algorithm: "ecdsa", PublicKeyPEM: pub}}, []Bundle{bundle}, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"empty":          "",
		"duplicate json": strings.Replace(string(valid), `"version":1`, `"version":1,"version":1`, 1),
		"unknown field":  strings.Replace(string(valid), `"version":1`, `"version":1,"extra":true`, 1),
		"trailing":       string(valid) + `{}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("%s manifest accepted", name)
		}
	}
	if _, err := Parse([]byte(strings.Repeat("x", MaxSize+1))); err == nil {
		t.Fatal("oversized manifest accepted")
	}
}
