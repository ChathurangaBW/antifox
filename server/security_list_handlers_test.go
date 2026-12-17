package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"antifox/db"
	"antifox/security/validation"
)

func TestSecurityValidationChecksHandler(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.securityValidationChecks(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/validation/checks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Checks []validation.Check `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Checks) == 0 || len(body.Checks) != len(validation.Catalog()) {
		t.Fatalf("checks: %d, catalog: %d", len(body.Checks), len(validation.Catalog()))
	}
}

func TestSecurityListReleaseGatesHandler(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_PG_DSN")
	if dsn == "" {
		t.Skip("database not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg}}
	rec := httptest.NewRecorder()
	s.securityListReleaseGates(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/release-gates", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Gates []*db.SecurityReleaseGate `json:"gates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Gates == nil {
		t.Fatal("gates must serialize as an array, not null")
	}

	// A closed connection must surface as a service error, not an empty success.
	closed, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	s = &Server{m: &Manager{pg: closed}}
	rec = httptest.NewRecorder()
	s.securityListReleaseGates(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/release-gates", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed database: status %d, want 503: %s", rec.Code, rec.Body.String())
	}
}
