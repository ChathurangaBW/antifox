// Command versiondiff compares two signed HTTP contract snapshots and emits a
// signed regression report. It is a release gate: it never starts a server or
// applies a policy.
package main

import (
	"crypto/ecdsa"
	"flag"
	"fmt"
	"os"

	"antifox/security/versiondiff"
)

func main() {
	baselinePath := flag.String("baseline", "", "baseline snapshot JSON")
	currentPath := flag.String("current", "", "current snapshot JSON")
	reportPath := flag.String("report", "", "report output path (default stdout)")
	baselineSig := flag.String("baseline-sig", "", "detached signature for the baseline snapshot")
	currentSig := flag.String("current-sig", "", "detached signature for the current snapshot")
	verifyKey := flag.String("verify-key", "", "ECDSA public key PEM used to verify snapshot signatures")
	signKey := flag.String("sign-key", "", "ECDSA private key PEM used to sign the report")
	strict := flag.Bool("strict", false, "also fail the gate on schema changes")
	flag.Parse()
	if *baselinePath == "" || *currentPath == "" {
		fail(2, "baseline and current snapshots are required")
	}
	baselineRaw := read(*baselinePath)
	currentRaw := read(*currentPath)
	if *verifyKey != "" {
		publicKey, err := versiondiff.ParsePublicKeyPEM(read(*verifyKey))
		if err != nil {
			fail(2, "verify key: %v", err)
		}
		verifySnapshot(baselineRaw, *baselineSig, publicKey, "baseline")
		verifySnapshot(currentRaw, *currentSig, publicKey, "current")
	} else if *baselineSig != "" || *currentSig != "" {
		fail(2, "snapshot signatures require -verify-key")
	}
	baseline, err := versiondiff.Parse(baselineRaw)
	if err != nil {
		fail(2, "baseline: %v", err)
	}
	current, err := versiondiff.Parse(currentRaw)
	if err != nil {
		fail(2, "current: %v", err)
	}
	report := versiondiff.Compare(baseline, current)
	encoded, err := report.Marshal()
	if err != nil {
		fail(2, "encode report: %v", err)
	}
	if *signKey != "" {
		if *reportPath == "" {
			fail(2, "-report is required when signing")
		}
		key, err := versiondiff.ParsePrivateKeyPEM(read(*signKey))
		if err != nil {
			fail(2, "sign key: %v", err)
		}
		signature, err := versiondiff.Sign(encoded, key)
		if err != nil {
			fail(2, "sign report: %v", err)
		}
		if err := os.WriteFile(*reportPath+".sig", signature, 0o600); err != nil {
			fail(2, "write signature: %v", err)
		}
	}
	if *reportPath != "" {
		if err := os.WriteFile(*reportPath, encoded, 0o600); err != nil {
			fail(2, "write report: %v", err)
		}
	} else {
		_, _ = os.Stdout.Write(encoded)
	}
	fmt.Fprintf(os.Stderr, "baseline=%d current=%d changes=%d regressions=%d\n",
		len(baseline.Contracts), len(current.Contracts), len(report.Changes), report.Regressions)
	if report.Regressions > 0 || (*strict && len(report.Changes) > report.Regressions) {
		os.Exit(1)
	}
}

func verifySnapshot(raw []byte, signaturePath string, key *ecdsa.PublicKey, label string) {
	if signaturePath == "" {
		fail(2, "%s signature is required with -verify-key", label)
	}
	signature := read(signaturePath)
	if err := versiondiff.Verify(raw, signature, key); err != nil {
		fail(1, "%s snapshot signature: %v", label, err)
	}
}

func read(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(2, "read %s: %v", path, err)
	}
	if len(raw) > versiondiff.MaxSize {
		fail(2, "%s exceeds size limit", path)
	}
	return raw
}

func fail(code int, format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(code)
}
