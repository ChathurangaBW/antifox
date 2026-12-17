// Package validation runs harmless, in-process control checks for an approved
// validation plan. A check never starts a tool, opens a network connection or
// touches a target; unsupported case names are reported, never assumed passed.
package validation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"antifox/db"
	"antifox/engine/tool"
	"antifox/security/intel"
	"antifox/security/policybundle"
	"antifox/security/taxii"
)

// MaxCases bounds one plan execution.
const MaxCases = 100

// Result is one measured case. Status is passed, failed or unsupported.
type Result struct {
	Case       string `json:"case"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Check is one named harmless control assertion.
type Check struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	run         func() error
}

var catalog = []Check{
	{ID: "isolation-required", Description: "an unconfigured process boundary refuses to launch a child", run: checkIsolationRequired},
	{ID: "audit-detail-redaction", Description: "credential-shaped audit detail keys are removed", run: checkAuditRedaction},
	{ID: "policy-signature-tamper", Description: "a valid signed policy bundle verifies and a tampered one does not", run: checkPolicySignature},
	{ID: "feed-indicator-quota", Description: "the feed parser enforces its indicator bound", run: checkIndicatorQuota},
	{ID: "taxii-path-boundary", Description: "TAXII collection identifiers cannot escape their path", run: checkTAXIIPath},
}

// Catalog lists supported checks in stable order.
func Catalog() []Check {
	out := make([]Check, len(catalog))
	copy(out, catalog)
	return out
}

// Run executes the named cases. Unknown names are recorded as unsupported.
func Run(cases []string) []Result {
	byID := make(map[string]Check, len(catalog))
	for _, check := range catalog {
		byID[check.ID] = check
	}
	results := make([]Result, 0, len(cases))
	for i, raw := range cases {
		if i >= MaxCases {
			break
		}
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		started := time.Now()
		check, ok := byID[strings.ToLower(name)]
		if !ok {
			results = append(results, Result{Case: name, Status: "unsupported", Detail: "unknown check id"})
			continue
		}
		result := Result{Case: name, Status: "passed"}
		if err := safeRun(check.run); err != nil {
			result.Status = "failed"
			result.Detail = bounded(err.Error())
		}
		result.DurationMS = time.Since(started).Milliseconds()
		results = append(results, result)
	}
	return results
}

func safeRun(run func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("check panicked: %v", recovered)
		}
	}()
	return run()
}

func bounded(s string) string {
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

func checkIsolationRequired() error {
	var isolation *tool.ProcessIsolation
	err := isolation.PrepareProcess(&exec.Cmd{Path: "/bin/true"})
	if !errors.Is(err, tool.ErrProcessIsolationRequired) {
		return fmt.Errorf("expected isolation refusal, got %v", err)
	}
	return nil
}

func checkAuditRedaction() error {
	redacted := db.RedactSecurityAuditDetail(map[string]any{
		"api_key": "fixture", "authorization": "fixture", "tool": "kept",
	})
	for _, key := range []string{"api_key", "authorization"} {
		if _, ok := redacted[key]; ok {
			return fmt.Errorf("%s was not redacted", key)
		}
	}
	if redacted["tool"] != "kept" {
		return errors.New("non-secret detail was dropped")
	}
	return nil
}

func checkPolicySignature() error {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	raw := []byte(fmt.Sprintf(`{"version":1,"policy_id":"validation-fixture","issued_at":%q,"expires_at":%q,"policies":[{"id":"p1","action":"deny","match":"fixture"}]}`,
		now.Add(-time.Hour).UTC().Format(time.RFC3339), now.Add(time.Hour).UTC().Format(time.RFC3339)))
	sum := sha256.Sum256(raw)
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return err
	}
	publicKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := policybundle.Verify(raw, signature, publicKey, now); err != nil {
		return fmt.Errorf("valid bundle rejected: %w", err)
	}
	if _, err := policybundle.Verify(append(append([]byte{}, raw...), ' '), signature, publicKey, now); err == nil {
		return errors.New("tampered bundle verified")
	}
	return nil
}

func checkIndicatorQuota() error {
	var body strings.Builder
	for i := 0; i <= intel.MaxIndicators; i++ {
		fmt.Fprintf(&body, "10.%d.%d.1\n", i/250, i%250)
	}
	if _, err := intel.Parse([]byte(body.String())); err == nil {
		return errors.New("indicator quota was not enforced")
	}
	return nil
}

func checkTAXIIPath() error {
	if _, err := taxii.ObjectsURL("http://127.0.0.1:1/api", "../escape"); err == nil {
		return errors.New("path traversal collection accepted")
	}
	if _, err := taxii.ObjectsURL("http://127.0.0.1:1/api", "c1"); err != nil {
		return fmt.Errorf("valid collection rejected: %w", err)
	}
	return nil
}
