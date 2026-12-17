package db

import "testing"

func TestRedactSecurityAuditDetailDropsCredentialKeys(t *testing.T) {
	got := RedactSecurityAuditDetail(map[string]any{
		"subject_id": 3,
		"auth_token": "synthetic-token",
		"PGPASSWORD": "synthetic-password",
		"status":     "approved",
	})
	if _, ok := got["auth_token"]; ok {
		t.Fatal("auth_token was exported")
	}
	if _, ok := got["PGPASSWORD"]; ok {
		t.Fatal("password key was exported")
	}
	if got["subject_id"] != 3 || got["status"] != "approved" {
		t.Fatalf("non-secret fields lost: %+v", got)
	}
}
