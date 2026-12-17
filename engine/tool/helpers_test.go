package tool

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateKeepsRuneBoundaries(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Fatalf("short string changed: %q", got)
	}
	if got := truncate("anything", 0); got != "anything" {
		t.Fatalf("zero max must disable truncation: %q", got)
	}
	long := strings.Repeat("é", 100) // two bytes per rune
	got := truncate(long, 51)        // odd budget forces an off-boundary cut
	if !utf8.ValidString(got) {
		t.Fatal("truncation produced invalid UTF-8")
	}
	if !strings.Contains(got, "characters truncated") {
		t.Fatalf("missing truncation notice: %q", got)
	}
	if len(got) > len(long) {
		t.Fatalf("truncation grew the string: %d > %d", len(got), len(long))
	}
}

func TestRuneSafeLenAndStart(t *testing.T) {
	s := "aé🙂" // 1 + 2 + 4 bytes
	if got := runeSafeLen(s, 0); got != 0 {
		t.Fatalf("zero max: %d", got)
	}
	if got := runeSafeLen(s, len(s)); got != len(s) {
		t.Fatalf("full length: %d", got)
	}
	if got := runeSafeLen(s, 2); got != 1 {
		t.Fatalf("must back up to the boundary before é: %d", got)
	}
	if got := runeSafeLen(s, 4); got != 3 {
		t.Fatalf("must back up before the emoji: %d", got)
	}
	if got := runeSafeStart([]byte(s[2:])); got != 1 {
		t.Fatalf("must skip the é continuation byte: %d", got)
	}
	if got := runeSafeStart([]byte(s[3:])); got != 0 {
		t.Fatalf("first emoji byte is already a boundary: %d", got)
	}
	if got := runeSafeStart([]byte{}); got != 0 {
		t.Fatalf("empty: %d", got)
	}
}

func TestCutHeadAndTail(t *testing.T) {
	s := "aé🙂b"
	if got := cutHead(s, 2); got != "a" {
		t.Fatalf("cutHead = %q", got)
	}
	if got := cutTail(s, 0); got != "" {
		t.Fatalf("cutTail zero = %q", got)
	}
	if got := cutTail(s, len(s)); got != s {
		t.Fatalf("cutTail full = %q", got)
	}
	if got := cutTail(s, 3); !utf8.ValidString(got) || !strings.HasSuffix(s, got) {
		t.Fatalf("cutTail = %q", got)
	}
}

func TestIsBinaryUsesPrefixOnly(t *testing.T) {
	if isBinary([]byte("plain text")) {
		t.Fatal("text detected as binary")
	}
	if !isBinary([]byte("head\x00tail")) {
		t.Fatal("NUL byte not detected")
	}
	prefix := append([]byte(strings.Repeat("x", 8000)), 0)
	if isBinary(prefix) {
		t.Fatal("a NUL after the first 8000 bytes must not classify the file as binary")
	}
}
