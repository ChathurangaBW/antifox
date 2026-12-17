package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"antifox/db"
)

func TestSecuritySourceCredentialLifecycleAndAuthorization(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	var admin, viewer *db.RBACUser
	var sourceIDs []int64
	t.Cleanup(func() {
		for _, sourceID := range sourceIDs {
			_, _ = m.pg.Exec(`DELETE FROM public.audit_logs WHERE category='security'
				AND action IN ('source_registered','source_credential_rotated')
				AND detail->>'source_id'=$1`, fmt.Sprint(sourceID))
		}
		_, _ = m.pg.Exec(`DELETE FROM sec_sources WHERE name IN
			('synthetic-feed-credential-fixture','synthetic-optional-feed-fixture')`)
		if admin != nil {
			_ = m.pg.DeleteRBACUser(admin.ID)
		}
		if viewer != nil {
			_ = m.pg.DeleteRBACUser(viewer.ID)
		}
		_ = m.Close()
	})
	s := New(context.Background(), m, t.TempDir(), dataDir)
	admin, err = m.pg.CreateRBACUser("feed-credential-admin-fixture", "", "synthetic-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	viewer, err = m.pg.CreateRBACUser("feed-credential-viewer-fixture", "", "synthetic-hash", true, []string{db.RBACRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := signJWT(s.jwtKey, admin.ID, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := signJWT(s.jwtKey, viewer.ID, viewer.Username)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	send := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	path := "/api/v1/security/intel/sources"
	payload := `{"name":"synthetic-feed-credential-fixture","source_type":"misp",
		"source_uri":"https://example.invalid/misp","auth_token":"synthetic-feed-key"}`
	if rec := send(http.MethodPost, path, "", payload); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated source creation: %d", rec.Code)
	}
	if rec := send(http.MethodPost, path, viewerToken, payload); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only source creation: %d", rec.Code)
	}
	rec := send(http.MethodPost, path, adminToken, payload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin source creation: %d %s", rec.Code, rec.Body.String())
	}
	var source db.SecuritySource
	if err := json.Unmarshal(rec.Body.Bytes(), &source); err != nil {
		t.Fatal(err)
	}
	if source.ID <= 0 || source.Enabled || !source.AuthTokenSet ||
		strings.Contains(rec.Body.String(), "synthetic-feed-key") ||
		strings.Contains(rec.Body.String(), "enc:v1:") {
		t.Fatal("source was enabled prematurely or response exposed credential", rec.Body.String())
	}
	sourceIDs = append(sourceIDs, source.ID)
	var stored string
	if err := m.pg.QueryRow(`SELECT auth_token FROM sec_sources WHERE id=$1`, source.ID).Scan(&stored); err != nil ||
		!strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, "synthetic-feed-key") {
		t.Fatalf("source token not sealed at rest: %v", err)
	}
	if got, err := m.SourceAuthToken(source.ID); err != nil || got != "synthetic-feed-key" {
		t.Fatalf("matching instance could not recover credential: %v", err)
	}
	if rec := send(http.MethodGet, path, viewerToken, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "auth_token_set") ||
		strings.Contains(rec.Body.String(), "synthetic-feed-key") ||
		strings.Contains(rec.Body.String(), "enc:v1:") {
		t.Fatalf("metadata response: %d %s", rec.Code, rec.Body.String())
	}
	wrong, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if got, err := wrong.SourceAuthToken(source.ID); err == nil || got != "" {
		t.Fatal("wrong per-instance key yielded a usable feed token")
	}
	wrongList := httptest.NewRecorder()
	(&Server{m: wrong}).securityListSources(wrongList,
		httptest.NewRequest(http.MethodGet, path, nil))
	if wrongList.Code != http.StatusOK {
		t.Fatalf("wrong-key source metadata unavailable: %d", wrongList.Code)
	}
	var wrongPayload struct {
		Sources []db.SecuritySource `json:"sources"`
	}
	if err := json.Unmarshal(wrongList.Body.Bytes(), &wrongPayload); err != nil {
		t.Fatal(err)
	}
	if len(wrongPayload.Sources) != 1 || !wrongPayload.Sources[0].AuthTokenSet ||
		!wrongPayload.Sources[0].AuthTokenUnreadable || wrongPayload.Sources[0].Enabled ||
		strings.Contains(wrongList.Body.String(), stored) ||
		strings.Contains(wrongList.Body.String(), "synthetic-feed-key") {
		t.Fatalf("unreadable feed credential status leaked or concealed: %s", wrongList.Body.String())
	}
	rotation := fmt.Sprintf("%s/%d/credential", path, source.ID)
	if rec := send(http.MethodPut, rotation, viewerToken, `{"auth_token":"not-allowed"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer rotated credential: %d", rec.Code)
	}
	if rec := send(http.MethodPut, rotation, adminToken, `{"auth_token":""}`); rec.Code != http.StatusNotFound {
		t.Fatalf("MISP credential was cleared: %d", rec.Code)
	}
	if got, err := m.SourceAuthToken(source.ID); err != nil || got != "synthetic-feed-key" {
		t.Fatalf("failed rotation changed credential: %v", err)
	}
	// Reject an audit insert on this manager connection. The token update must
	// roll back along with its audit row, while the real schema stays untouched.
	m.pg.SetMaxOpenConns(1)
	if _, err := m.pg.Exec(`CREATE TEMP TABLE audit_logs (LIKE public.audit_logs INCLUDING DEFAULTS);
		ALTER TABLE audit_logs ADD CONSTRAINT fixture_no_security_audit
		CHECK (category <> 'security')`); err != nil {
		t.Fatal(err)
	}
	if rec := send(http.MethodPut, rotation, adminToken, `{"auth_token":"synthetic-must-rollback"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed audit was not reported: %d %s", rec.Code, rec.Body.String())
	}
	if got, err := m.SourceAuthToken(source.ID); err != nil || got != "synthetic-feed-key" {
		t.Fatalf("failed audit did not roll back token: %v", err)
	}
	if _, err := m.pg.Exec(`DROP TABLE audit_logs`); err != nil {
		t.Fatal(err)
	}
	if rec := send(http.MethodPut, rotation, adminToken, `{"auth_token":"synthetic-rotated-key"}`); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), "synthetic-rotated-key") {
		t.Fatalf("rotation failed or leaked token: %d %s", rec.Code, rec.Body.String())
	}
	if got, err := m.SourceAuthToken(source.ID); err != nil || got != "synthetic-rotated-key" {
		t.Fatalf("rotation not effective: %v", err)
	}
	if rec := send(http.MethodGet, path, adminToken, ""); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), `"auth_token_unreadable":true`) {
		t.Fatalf("readable feed reported recovery after rotation: %d %s", rec.Code, rec.Body.String())
	}
	var auditCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM public.audit_logs
		WHERE category='security' AND action IN ('source_registered','source_credential_rotated')
		AND actor=$1 AND detail->>'actor_id'=$2 AND detail->>'source_id'=$3
		AND detail::text NOT LIKE '%synthetic-feed-key%'
		AND detail::text NOT LIKE '%synthetic-rotated-key%'`,
		admin.Username, admin.ID, fmt.Sprint(source.ID)).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("expected two redacted, attributed audit events: %d %v", auditCount, err)
	}
	optional := send(http.MethodPost, path, adminToken, `{"name":"synthetic-optional-feed-fixture",
		"source_type":"http","source_uri":"https://example.invalid/feed"}`)
	if optional.Code != http.StatusCreated {
		t.Fatalf("optional unauthenticated feed registration failed: %d %s", optional.Code, optional.Body.String())
	}
	var httpSource db.SecuritySource
	if err := json.Unmarshal(optional.Body.Bytes(), &httpSource); err != nil {
		t.Fatal(err)
	}
	sourceIDs = append(sourceIDs, httpSource.ID)
	if httpSource.Enabled || httpSource.AuthTokenSet {
		t.Fatal("new HTTP feed must remain inactive without a token")
	}
	httpRotation := fmt.Sprintf("%s/%d/credential", path, httpSource.ID)
	if rec := send(http.MethodPut, httpRotation, adminToken, `{"auth_token":"synthetic-http-key"}`); rec.Code != http.StatusOK {
		t.Fatalf("optional HTTP token set failed: %d", rec.Code)
	}
	if rec := send(http.MethodPut, httpRotation, adminToken, `{"auth_token":""}`); rec.Code != http.StatusOK {
		t.Fatalf("optional HTTP token clear failed: %d", rec.Code)
	}
	if got, err := m.SourceAuthToken(httpSource.ID); err != nil || got != "" {
		t.Fatalf("optional HTTP token not cleared: %q %v", got, err)
	}
	if rec := send(http.MethodPost, path, adminToken, `{"name":"synthetic-bad-url",
		"source_type":"http","source_uri":"https://user:password@example.invalid/feed"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("source URL accepted embedded credentials: %d", rec.Code)
	}
}
