package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"antifox/db"
)

func TestSecurityRoutePermissions(t *testing.T) {
	tests := []struct {
		method, path, want string
	}{
		{http.MethodGet, "/api/v1/security", "security:read"},
		{http.MethodGet, "/api/v1/security/intel/sources", "security:read"},
		{http.MethodPost, "/api/v1/security/intel/sources", "security:write"},
		{http.MethodPost, "/api/v1/security/intel/sources/3/pull", "security:write"},
		{http.MethodGet, "/api/v1/security/intel/decisions", "security:read"},
		{http.MethodPost, "/api/v1/security/intel/imports", "security:write"},
		{http.MethodPost, "/api/v1/security/intel/decisions/3/verdict", "security:write"},
		{http.MethodPost, "/api/v1/security/intel/decisions/3/rollback", "security:write"},
		{http.MethodPost, "/api/v1/security/rules/3/approve", "security:approve"},
		{http.MethodPost, "/api/v1/security/plans/3/reject", "security:approve"},
		{http.MethodPost, "/api/v1/security/releases/3", "security:approve"},
		{http.MethodPost, "/api/v1/security/proposals/3/release-request", "security:approve"},
		{http.MethodPost, "/api/v1/security/validation/plans/3/evidence", "security:write"},
		{http.MethodPost, "/api/v1/security/validation/plans/3/execute", "security:write"},
		{http.MethodGet, "/api/v1/security/validation/runs", "security:read"},
		{http.MethodPost, "/api/v1/security/validation/evidence/3/close", "security:write"},
		{http.MethodGet, "/api/v1/security/review-handoffs", "security:read"},
		{http.MethodGet, "/api/v1/security/audit", "security:read"},
		{http.MethodGet, "/api/v1/security/audit/export", "security:export"},
		{http.MethodGet, "/api/v1/security/users", "security:admin"},
		{http.MethodPost, "/api/v1/security/users", "security:admin"},
		{http.MethodPost, "/api/v1/security/runtime/emergency-stop", "security:admin"},
		{http.MethodPost, "/api/v1/security/policy-bundles/3/activate", "security:admin"},
		{http.MethodPost, "/api/v1/security/policy-activations/3/revoke", "security:admin"},
		{http.MethodGet, "/api/v1/security/policy-activations", "security:read"},
		{http.MethodPost, "/api/intercept/rules", "intercept:policy"},
		{http.MethodPut, "/api/intercept/tool-config", "intercept:policy"},
		{http.MethodPost, "/api/intercept/pending/3/decide", "intercept:write"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			if got := permissionForRequest(tc.method, tc.path); got != tc.want {
				t.Fatalf("permissionForRequest(%q, %q) = %q, want %q", tc.method, tc.path, got, tc.want)
			}
		})
	}
	if securityRoute("/api/v1/security-extra") || !securityRoute("/api/v1/security/unknown") {
		t.Fatal("security API namespace boundary is not segment-scoped")
	}
}

// The legacy RBAC toggle must never grant access to the security API or to
// interception-policy edits. Exercise the real auth middleware, not only its
// route-to-permission mapping.
func TestSecurityPermissionsCannotBeDisabled(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	if err := m.pg.SetBool("rbac.enforce", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetBool("rbac.enforce", true) })
	viewer, err := m.pg.CreateRBACUser("security-viewer-fixture", "", "test-password-hash", true, []string{db.RBACRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteRBACUser(viewer.ID) })
	token, err := signJWT(s.jwtKey, viewer.ID, viewer.Username)
	if err != nil {
		t.Fatal(err)
	}
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/v1/security/intel", http.StatusNoContent},
		{http.MethodPost, "/api/v1/security/intel", http.StatusForbidden},
		{http.MethodPost, "/api/v1/security/rules/1/approve", http.StatusForbidden},
		{http.MethodGet, "/api/v1/security/users", http.StatusForbidden},
		{http.MethodGet, "/api/v1/security/audit/export", http.StatusForbidden},
		{http.MethodPost, "/api/intercept/rules", http.StatusForbidden},
		{http.MethodPost, "/api/intercept/pending/3/decide", http.StatusForbidden},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			protected.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
			}
		})
	}
}
