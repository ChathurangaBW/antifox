package validation

import (
	"strings"
	"testing"
)

func TestCatalogChecksPass(t *testing.T) {
	catalog := Catalog()
	if len(catalog) == 0 {
		t.Fatal("empty catalog")
	}
	cases := make([]string, 0, len(catalog))
	for _, check := range catalog {
		if check.ID == "" || check.Description == "" {
			t.Fatalf("invalid check: %+v", check)
		}
		cases = append(cases, check.ID)
	}
	for _, result := range Run(cases) {
		if result.Status != "passed" {
			t.Fatalf("check failed: %+v", result)
		}
	}
}

func TestRunReportsUnsupportedAndDeduplicatesNothing(t *testing.T) {
	results := Run([]string{"isolation-required", "  ", "not-a-check", "ISOLATION-REQUIRED"})
	if len(results) != 3 {
		t.Fatalf("results: %+v", results)
	}
	if results[0].Status != "passed" || results[1].Status != "unsupported" || results[2].Status != "passed" {
		t.Fatalf("statuses: %+v", results)
	}
}

func TestRunBoundsCaseCount(t *testing.T) {
	cases := make([]string, MaxCases+10)
	for i := range cases {
		cases[i] = "isolation-required"
	}
	if got := len(Run(cases)); got != MaxCases {
		t.Fatalf("ran %d cases, want %d", got, MaxCases)
	}
}

func TestCatalogIsStableCopy(t *testing.T) {
	first := Catalog()
	first[0].ID = strings.Repeat("x", 10)
	if Catalog()[0].ID == first[0].ID {
		t.Fatal("catalog was mutated through its returned slice")
	}
}

func TestBoundedLimitsDetailTo512Bytes(t *testing.T) {
	short := "ordinary failure"
	if got := bounded(short); got != short {
		t.Fatalf("short detail changed: %q", got)
	}
	exact := strings.Repeat("a", 512)
	if got := bounded(exact); got != exact {
		t.Fatalf("512-byte detail changed (len %d)", len(got))
	}
	long := strings.Repeat("b", 600)
	if got := bounded(long); got != long[:512] {
		t.Fatalf("long detail was not capped at 512 bytes (len %d)", len(got))
	}
}
