// Package keydist builds and verifies signed trust-distribution manifests.
// A manifest carries public verification keys and bundle digests to nodes.
// Accepting one records review metadata: it never installs a key or activates
// a policy.
package keydist

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// MaxSize bounds one manifest.
	MaxSize = 1 << 20
	// MaxKeys bounds distributed verification keys.
	MaxKeys = 5
	// MaxBundles bounds listed bundle digests.
	MaxBundles = 500
	// Version is the only accepted schema.
	Version = 1
)

// Key is a distributed public verification key.
type Key struct {
	Fingerprint  string `json:"fingerprint"`
	Algorithm    string `json:"algorithm"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// Bundle is one policy bundle digest in the manifest.
type Bundle struct {
	Digest    string    `json:"digest"`
	PolicyID  string    `json:"policy_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Manifest is the signed distribution document.
type Manifest struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Keys        []Key     `json:"keys"`
	Bundles     []Bundle  `json:"bundles"`
}

var (
	// ErrManifestInvalid reports malformed or ambiguous manifest content.
	ErrManifestInvalid = errors.New("invalid trust manifest")
	// ErrSignature reports a manifest not signed by the pinned key.
	ErrSignature = errors.New("trust manifest signature verification failed")
)

func hex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Build validates and encodes a manifest deterministically.
func Build(keys []Key, bundles []Bundle, now time.Time) ([]byte, error) {
	manifest := Manifest{Version: Version, GeneratedAt: now.UTC(), Keys: keys, Bundles: bundles}
	if err := validate(manifest); err != nil {
		return nil, err
	}
	return json.Marshal(manifest)
}

// Parse strictly decodes a bounded manifest.
func Parse(raw []byte) (*Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxSize {
		return nil, ErrManifestInvalid
	}
	if err := checkDuplicateKeys(raw); err != nil {
		return nil, ErrManifestInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest Manifest
	if err := dec.Decode(&manifest); err != nil {
		return nil, ErrManifestInvalid
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrManifestInvalid
	}
	if err := validate(manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func validate(m Manifest) error {
	if m.Version != Version || m.GeneratedAt.IsZero() {
		return ErrManifestInvalid
	}
	if len(m.Keys) == 0 || len(m.Keys) > MaxKeys || len(m.Bundles) > MaxBundles {
		return ErrManifestInvalid
	}
	seenKeys := map[string]bool{}
	for _, key := range m.Keys {
		if !hex64(key.Fingerprint) || seenKeys[key.Fingerprint] {
			return ErrManifestInvalid
		}
		seenKeys[key.Fingerprint] = true
		if key.Algorithm != "ecdsa" && key.Algorithm != "ed25519" {
			return ErrManifestInvalid
		}
		parsed, err := ParsePublicKeyPEM([]byte(key.PublicKeyPEM))
		if err != nil {
			return ErrManifestInvalid
		}
		der, err := x509.MarshalPKIXPublicKey(parsed)
		if err != nil {
			return ErrManifestInvalid
		}
		sum := sha256.Sum256(der)
		if hex.EncodeToString(sum[:]) != key.Fingerprint {
			return ErrManifestInvalid
		}
	}
	seenBundles := map[string]bool{}
	for _, bundle := range m.Bundles {
		if !hex64(bundle.Digest) || seenBundles[bundle.Digest] ||
			strings.TrimSpace(bundle.PolicyID) == "" || len(bundle.PolicyID) > 128 || bundle.ExpiresAt.IsZero() {
			return ErrManifestInvalid
		}
		seenBundles[bundle.Digest] = true
	}
	return nil
}

// Sign produces an ASN.1 ECDSA signature over the SHA-256 of raw.
func Sign(raw []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxSize || key == nil {
		return nil, errors.New("invalid manifest signing request")
	}
	sum := sha256.Sum256(raw)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

// Verify checks raw against the pinned distribution key.
func Verify(raw, signature []byte, pinned *ecdsa.PublicKey) error {
	if len(raw) == 0 || len(raw) > MaxSize || len(signature) == 0 || pinned == nil {
		return ErrSignature
	}
	sum := sha256.Sum256(raw)
	if !ecdsa.VerifyASN1(pinned, sum[:], signature) {
		return ErrSignature
	}
	return nil
}

// ParsePublicKeyPEM accepts a PKIX ECDSA or Ed25519 public key.
func ParsePublicKeyPEM(raw []byte) (any, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("invalid public key encoding")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	switch key.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
		return key, nil
	default:
		return nil, errors.New("unsupported public key type")
	}
}

// ParsePinnedKey accepts the ECDSA key used to verify distribution manifests.
func ParsePinnedKey(raw []byte) (*ecdsa.PublicKey, error) {
	key, err := ParsePublicKeyPEM(raw)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("pinned key must be ECDSA")
	}
	return pub, nil
}

// ParsePrivateKeyPEM accepts a PKCS#8 or SEC1 ECDSA private key.
func ParsePrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("invalid private key encoding")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecdsaKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("unsupported private key type")
		}
		return ecdsaKey, nil
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	return key, nil
}

func checkDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []map[string]bool
	expectKey := false
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				stack = append(stack, map[string]bool{})
				expectKey = true
			case '[':
				stack = append(stack, nil)
				expectKey = false
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("unbalanced JSON")
				}
				stack = stack[:len(stack)-1]
				expectKey = len(stack) > 0 && stack[len(stack)-1] != nil
			}
		case string:
			if expectKey && len(stack) > 0 && stack[len(stack)-1] != nil {
				keys := stack[len(stack)-1]
				if keys[value] {
					return fmt.Errorf("duplicate key %q", value)
				}
				keys[value] = true
				expectKey = false
			} else {
				expectKey = true
			}
		default:
			expectKey = true
		}
	}
}

// Fingerprint returns the SHA-256 of a public key's DER encoding.
func Fingerprint(key any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// Algorithm names the supported key type.
func Algorithm(key any) string {
	switch key.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa"
	case ed25519.PublicKey:
		return "ed25519"
	}
	return ""
}
