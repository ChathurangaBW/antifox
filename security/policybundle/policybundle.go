// Package policybundle verifies detached signatures over bounded policy
// bundles and returns inert, parsed review data. It never installs or applies
// a policy, starts a tool, or enables a detection.
package policybundle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"unicode/utf8"
)

const (
	// MaxSize bounds one signed bundle.
	MaxSize = 1 << 20
	// MaxPolicies bounds the review list inside one bundle.
	MaxPolicies = 1000
	// Version is the only bundle schema accepted.
	Version = 1
)

// Bundle is the signed policy review document.
type Bundle struct {
	Version   int       `json:"version"`
	PolicyID  string    `json:"policy_id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Policies  []Policy  `json:"policies"`
}

// Policy is an inert rule description awaiting human review.
type Policy struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	Match   string `json:"match"`
	Message string `json:"message,omitempty"`
}

// Verified is the parsed bundle plus provenance for a review record.
type Verified struct {
	Bundle Bundle
	Digest string // SHA-256 of the exact signed bytes
	Signer string // SHA-256 fingerprint of the DER public key
}

// Verify checks the detached signature first, then strictly parses and
// validates the bundle. now is explicit so expiry is testable.
func Verify(raw, signature, publicKeyPEM []byte, now time.Time) (*Verified, error) {
	if len(raw) == 0 || len(raw) > MaxSize {
		return nil, errors.New("bundle size out of range")
	}
	if len(signature) == 0 {
		return nil, errors.New("missing signature")
	}
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("invalid public key encoding")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(raw)
		if !ecdsa.VerifyASN1(pub, sum[:], signature) {
			return nil, errors.New("signature verification failed")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, raw, signature) {
			return nil, errors.New("signature verification failed")
		}
	default:
		return nil, errors.New("unsupported public key type")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	signer := sha256.Sum256(der)
	if err := checkDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var bundle Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, errors.New("invalid bundle document")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing bundle data")
	}
	if err := validate(bundle, now); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	return &Verified{Bundle: bundle, Digest: hex.EncodeToString(digest[:]), Signer: hex.EncodeToString(signer[:])}, nil
}

func validate(b Bundle, now time.Time) error {
	if b.Version != Version {
		return fmt.Errorf("unsupported bundle version %d", b.Version)
	}
	if strings.TrimSpace(b.PolicyID) == "" || utf8.RuneCountInString(b.PolicyID) > 128 {
		return errors.New("invalid policy id")
	}
	if b.IssuedAt.IsZero() || b.ExpiresAt.IsZero() || !b.ExpiresAt.After(b.IssuedAt) {
		return errors.New("invalid bundle validity window")
	}
	if now.After(b.ExpiresAt) {
		return errors.New("bundle expired")
	}
	if len(b.Policies) == 0 || len(b.Policies) > MaxPolicies {
		return errors.New("policy count out of range")
	}
	seen := map[string]bool{}
	for _, p := range b.Policies {
		if strings.TrimSpace(p.ID) == "" || utf8.RuneCountInString(p.ID) > 128 || seen[p.ID] {
			return errors.New("invalid or duplicate policy id")
		}
		seen[p.ID] = true
		switch p.Action {
		case "allow", "deny", "ask":
		default:
			return errors.New("invalid policy action")
		}
		if strings.TrimSpace(p.Match) == "" || utf8.RuneCountInString(p.Match) > 2048 {
			return errors.New("invalid policy match")
		}
		if utf8.RuneCountInString(p.Message) > 1024 {
			return errors.New("policy message too long")
		}
	}
	return nil
}

// checkDuplicateKeys rejects ambiguous JSON where a later key would silently
// override an earlier signed value.
func checkDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []map[string]bool
	expectKey := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("invalid bundle JSON")
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, map[string]bool{})
				expectKey = true
			case '[':
				stack = append(stack, nil)
				expectKey = false
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("invalid bundle JSON")
				}
				stack = stack[:len(stack)-1]
				expectKey = len(stack) > 0 && stack[len(stack)-1] != nil
			}
		case string:
			if expectKey && len(stack) > 0 && stack[len(stack)-1] != nil {
				keys := stack[len(stack)-1]
				if keys[t] {
					return fmt.Errorf("duplicate bundle key %q", t)
				}
				keys[t] = true
				expectKey = false
			} else {
				expectKey = true
			}
		default:
			expectKey = true
		}
	}
}
