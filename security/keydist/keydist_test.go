package keydist

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

func TestPrivateKeyPEMAcceptsPKCS8AndSEC1(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"pkcs8": pkcs8, "sec1": sec1} {
		raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		got, err := ParsePrivateKeyPEM(raw)
		if err != nil || !got.Equal(key) {
			t.Fatalf("%s private key: %v", name, err)
		}
	}
	if _, err := ParsePrivateKeyPEM([]byte("not a key")); err == nil {
		t.Fatal("garbage accepted as a private key")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPEM})); err == nil {
		t.Fatal("non-ECDSA private key accepted")
	}
}

func TestAlgorithmNamesSupportedKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := Algorithm(&key.PublicKey); got != "ecdsa" {
		t.Fatalf("ecdsa: %q", got)
	}
	if got := Algorithm(pub); got != "ed25519" {
		t.Fatalf("ed25519: %q", got)
	}
	if got := Algorithm(nil); got != "" {
		t.Fatalf("unsupported key: %q", got)
	}
}

func TestManifestSigningAndPublicKeyValidation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"version":1}`)
	signature, err := Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(raw, signature, &key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := Verify([]byte(`{"version":2}`), signature, &key.PublicKey); err == nil {
		t.Fatal("altered manifest verified")
	}
	if _, err := Sign(nil, key); err == nil {
		t.Fatal("empty manifest signed")
	}
	if _, err := Sign(raw, nil); err == nil {
		t.Fatal("nil key signed")
	}
	if err := Verify(raw, nil, &key.PublicKey); err == nil {
		t.Fatal("missing signature verified")
	}
	if err := Verify(raw, signature, nil); err == nil {
		t.Fatal("nil key verified")
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPub})); err == nil {
		t.Fatal("non-ECDSA/Ed25519 public key accepted")
	}
	if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})); err == nil {
		t.Fatal("wrong PEM block type accepted")
	}
	if _, err := ParsePinnedKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("garbage")})); err == nil {
		t.Fatal("garbage pinned key accepted")
	}
}
