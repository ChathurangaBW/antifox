// Package versiondiff compares normalized HTTP contract snapshots and signs
// the resulting report. It is release evidence only: it never starts a server,
// applies a policy or contacts a target.
package versiondiff

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

const (
	// MaxSize bounds one snapshot or report.
	MaxSize = 1 << 20
	// MaxContracts bounds one snapshot.
	MaxContracts = 5000
)

// Contract is one normalized request/response signature.
type Contract struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Schema string `json:"schema"`
}

// Snapshot is a named set of contracts captured from one build.
type Snapshot struct {
	Version   string     `json:"version"`
	Contracts []Contract `json:"contracts"`
}

// Change is one difference between snapshots.
type Change struct {
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Kind     string    `json:"kind"` // added | removed | status | schema
	Baseline *Contract `json:"baseline,omitempty"`
	Current  *Contract `json:"current,omitempty"`
}

// Report is the deterministic diff result.
type Report struct {
	BaselineVersion string   `json:"baseline_version"`
	CurrentVersion  string   `json:"current_version"`
	Changes         []Change `json:"changes"`
	Regressions     int      `json:"regressions"`
}

var (
	// ErrSnapshotInvalid reports malformed or ambiguous snapshot content.
	ErrSnapshotInvalid = errors.New("invalid contract snapshot")
	// ErrSignature reports a detached signature that does not match.
	ErrSignature = errors.New("signature verification failed")
)

// Parse decodes a bounded snapshot, rejecting unknown and duplicate fields.
func Parse(raw []byte) (*Snapshot, error) {
	if len(raw) == 0 || len(raw) > MaxSize {
		return nil, ErrSnapshotInvalid
	}
	if err := checkDuplicateKeys(raw); err != nil {
		return nil, ErrSnapshotInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var snapshot Snapshot
	if err := dec.Decode(&snapshot); err != nil {
		return nil, ErrSnapshotInvalid
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrSnapshotInvalid
	}
	if strings.TrimSpace(snapshot.Version) == "" || len(snapshot.Version) > 128 {
		return nil, ErrSnapshotInvalid
	}
	if len(snapshot.Contracts) == 0 || len(snapshot.Contracts) > MaxContracts {
		return nil, ErrSnapshotInvalid
	}
	seen := map[string]bool{}
	for _, contract := range snapshot.Contracts {
		if contract.Method == "" || len(contract.Method) > 16 ||
			!strings.HasPrefix(contract.Path, "/") || len(contract.Path) > 512 ||
			contract.Status < 100 || contract.Status > 599 || len(contract.Schema) > 4096 {
			return nil, ErrSnapshotInvalid
		}
		key := contract.Method + " " + contract.Path
		if seen[key] {
			return nil, ErrSnapshotInvalid
		}
		seen[key] = true
	}
	return &snapshot, nil
}

// Compare classifies differences. A removed contract or a changed status is a
// regression; schema and added-contract changes need review but are counted
// separately.
func Compare(baseline, current *Snapshot) Report {
	report := Report{BaselineVersion: baseline.Version, CurrentVersion: current.Version, Changes: []Change{}}
	index := func(snapshot *Snapshot) map[string]Contract {
		out := make(map[string]Contract, len(snapshot.Contracts))
		for _, contract := range snapshot.Contracts {
			out[contract.Method+" "+contract.Path] = contract
		}
		return out
	}
	oldIndex, newIndex := index(baseline), index(current)
	keys := make([]string, 0, len(oldIndex)+len(newIndex))
	for key := range oldIndex {
		keys = append(keys, key)
	}
	for key := range newIndex {
		if _, ok := oldIndex[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		old, hadOld := oldIndex[key]
		cur, hasNew := newIndex[key]
		switch {
		case !hasNew:
			report.Changes = append(report.Changes, Change{Method: old.Method, Path: old.Path, Kind: "removed", Baseline: &old})
			report.Regressions++
		case !hadOld:
			report.Changes = append(report.Changes, Change{Method: cur.Method, Path: cur.Path, Kind: "added", Current: &cur})
		case old.Status != cur.Status:
			report.Changes = append(report.Changes, Change{Method: cur.Method, Path: cur.Path, Kind: "status", Baseline: &old, Current: &cur})
			report.Regressions++
		case old.Schema != cur.Schema:
			report.Changes = append(report.Changes, Change{Method: cur.Method, Path: cur.Path, Kind: "schema", Baseline: &old, Current: &cur})
		}
	}
	return report
}

// Marshal returns a deterministic report encoding.
func (r Report) Marshal() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// Sign produces an ASN.1 ECDSA signature over the SHA-256 of report.
func Sign(report []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	if len(report) == 0 || len(report) > MaxSize || key == nil {
		return nil, errors.New("invalid signing request")
	}
	sum := sha256.Sum256(report)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

// Verify checks a detached signature over report.
func Verify(report, signature []byte, key *ecdsa.PublicKey) error {
	if len(report) == 0 || len(report) > MaxSize || len(signature) == 0 || key == nil {
		return ErrSignature
	}
	sum := sha256.Sum256(report)
	if !ecdsa.VerifyASN1(key, sum[:], signature) {
		return ErrSignature
	}
	return nil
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

// ParsePublicKeyPEM accepts a PKIX ECDSA public key.
func ParsePublicKeyPEM(raw []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("invalid public key encoding")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	ecdsaKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("unsupported public key type")
	}
	return ecdsaKey, nil
}

// checkDuplicateKeys rejects JSON where a later key would override an earlier
// signed value.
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
