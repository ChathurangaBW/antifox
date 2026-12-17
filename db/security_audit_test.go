package db

import "testing"

func TestRedactSecurityAuditDetail(t *testing.T) {
	in := map[string]any{
		"api_key": "fixture", "APIKey": "fixture", "api-key": "fixture",
		"Authorization": "fixture", "db_password": "fixture", "private_key": "fixture",
		"safe": "kept", "tool": "bash",
	}
	out := RedactSecurityAuditDetail(in)
	for _, key := range []string{"api_key", "APIKey", "api-key", "Authorization", "db_password", "private_key"} {
		if _, ok := out[key]; ok {
			t.Fatalf("%s was not redacted", key)
		}
	}
	if out["safe"] != "kept" || out["tool"] != "bash" {
		t.Fatalf("non-secret detail dropped: %+v", out)
	}
	if len(in) != 8 {
		t.Fatal("input map was mutated")
	}
	if got := RedactSecurityAuditDetail(nil); len(got) != 0 {
		t.Fatalf("nil detail: %+v", got)
	}
}
