package secretbox

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOfflineEvidenceSealingIsBoundedAndFailClosed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	box, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("fixture content\n"), 5000)
	sealed, err := box.SealEvidence(body)
	if err != nil || !strings.HasPrefix(sealed, evidencePrefix) || strings.Contains(sealed, "fixture content") {
		t.Fatalf("evidence was not sealed: %v", err)
	}
	reopened, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := reopened.OpenEvidence(sealed); err != nil || !bytes.Equal(opened, body) {
		t.Fatalf("reloaded key lost evidence: %v", err)
	}
	other, err := LoadOrCreate(filepath.Join(t.TempDir(), "different"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		reader *Box
		stored string
	}{
		{"wrong key", other, sealed},
		{"plaintext", box, string(body)},
		{"credential domain", box, prefix + strings.TrimPrefix(sealed, evidencePrefix)},
		{"malformed", box, evidencePrefix + "!"},
		{"tampered", box, sealed[:len(sealed)-1] + "!"},
	} {
		if _, err := tc.reader.OpenEvidence(tc.stored); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	if _, err := box.SealEvidence(bytes.Repeat([]byte("x"), maxEvidenceLen+1)); err == nil {
		t.Fatal("oversized evidence accepted")
	}
	if _, err := box.SealEvidence(nil); err == nil {
		t.Fatal("empty evidence accepted")
	}
	if _, err := box.Seal(strings.Repeat("x", maxSecretLen+1)); err == nil {
		t.Fatal("evidence support weakened credential size cap")
	}
}

func TestSealOpenAndLegacy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	box, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := mustStat(t, filepath.Join(dir, "secret.key")).Mode().Perm(); mode != 0o600 {
		t.Fatalf("key mode %o, want 600", mode)
	}
	for _, value := range []string{"credential", "enc:v1:literal-value", ""} {
		sealed, err := box.Seal(value)
		if err != nil {
			t.Fatal(err)
		}
		if value != "" && (sealed == value || !strings.HasPrefix(sealed, prefix)) {
			t.Fatal("secret was not encrypted")
		}
		opened, err := box.Open(sealed)
		if err != nil || opened != value {
			t.Fatalf("round trip failed: %v", err)
		}
	}
	legacy, err := box.Open("old-plaintext")
	if err != nil || legacy != "old-plaintext" {
		t.Fatal("legacy plaintext did not read")
	}
	reloaded, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := box.Seal("persisted")
	if opened, err := reloaded.Open(sealed); err != nil || opened != "persisted" {
		t.Fatal("reloaded key cannot decrypt", err)
	}
}

func TestWrongKeyTamperAndInvalidKeyFailClosed(t *testing.T) {
	box, err := LoadOrCreate(filepath.Join(t.TempDir(), "one"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := LoadOrCreate(filepath.Join(t.TempDir(), "two"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := box.Seal("credential")
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("wrong key accepted")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, prefix))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if _, err := box.Open(prefix + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := box.Open(prefix + "!"); err == nil {
		t.Fatal("malformed ciphertext accepted")
	}
	if _, err := box.Seal(strings.Repeat("x", maxSecretLen+1)); err == nil {
		t.Fatal("oversized secret accepted")
	}
	dir := filepath.Join(t.TempDir(), "invalid")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(keyPath, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("invalid existing key replaced")
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "invalid" {
		t.Fatal("invalid key was modified")
	}
	if err := os.WriteFile(keyPath, make([]byte, keySize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("world-readable existing key accepted")
	}
}

func TestConcurrentCreationUsesOneKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	var wg sync.WaitGroup
	boxes := make([]*Box, 8)
	errs := make([]error, len(boxes))
	for i := range boxes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			boxes[i], errs[i] = LoadOrCreate(dir)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent load %d: %v", i, err)
		}
		sealed, err := boxes[i].Seal("shared")
		if err != nil {
			t.Fatal(err)
		}
		for j, box := range boxes {
			if got, err := box.Open(sealed); err != nil || got != "shared" {
				t.Fatalf("box %d cannot read box %d: %v", j, i, err)
			}
		}
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
