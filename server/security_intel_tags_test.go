package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"antifox/db"
)

func TestIndicatorTagsAffectVerdicts(t *testing.T) {
	f := newRBACAuditFixture(t)
	name := "tag-fixture-" + f.suffix
	source, err := f.m.pg.CreateSecuritySource(name, "http", "https://example.invalid/feed", "", "",
		f.admin.ID, f.admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_indicators WHERE source_id=$1`, source.ID)
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_decisions WHERE source_id=$1`, source.ID)
		_, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, source.ID)
	})
	imported, err := f.m.pg.ImportSecurityIntelIndicators(source.ID, "intake:tag-fixture", f.admin.ID,
		f.admin.Username, []db.IntelIndicator{{Kind: "domain", Value: "tag-fixture.example"}})
	if err != nil {
		t.Fatal(err)
	}
	indicators, _, err := f.m.pg.ListSecurityIntelIndicators(source.ID, imported.ID, 10, 0)
	if err != nil || len(indicators) != 1 {
		t.Fatalf("indicators: %+v %v", indicators, err)
	}
	tagsPath := fmt.Sprintf("/api/v1/security/intel/indicators/%d/tags", indicators[0].ID)
	if rec := f.send(http.MethodPut, tagsPath, f.viewT, `{"tags":["malicious"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer tagging: %d", rec.Code)
	}
	rec := f.send(http.MethodPut, tagsPath, f.adminT, `{"tags":["Malicious","malicious","review"]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":["malicious","review"]`) {
		t.Fatalf("tagging: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, tagsPath, f.adminT, `{"tags":["bad tag!"]}`); rec.Code != http.StatusConflict {
		t.Fatalf("invalid tags: %d", rec.Code)
	}
	verdictPath := fmt.Sprintf("/api/v1/security/intel/decisions/%d/verdict", imported.ID)
	if rec := f.send(http.MethodPost, verdictPath, f.adminT, `{"verdict":"allow"}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "override") {
		t.Fatalf("conflicting verdict: %d %s", rec.Code, rec.Body)
	}
	rec = f.send(http.MethodPost, verdictPath, f.adminT, `{"verdict":"allow","override":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("overridden verdict: %d %s", rec.Code, rec.Body)
	}
	var overridden db.SecurityIntelDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &overridden); err != nil {
		t.Fatal(err)
	}
	var auditOverride bool
	if err := f.m.pg.QueryRow(`SELECT (detail->>'tag_override')::boolean FROM audit_logs
		WHERE action='intel_verdict' AND detail->>'decision_id'=$1`, fmt.Sprint(overridden.ID)).Scan(&auditOverride); err != nil || !auditOverride {
		t.Fatalf("override audit: %t %v", auditOverride, err)
	}
	// An untagged import is unaffected by the tag rule.
	untagged, err := f.m.pg.ImportSecurityIntelIndicators(source.ID, "intake:untagged-fixture", f.admin.ID,
		f.admin.Username, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/decisions/%d/verdict", untagged.ID),
		f.adminT, `{"verdict":"deny"}`); rec.Code != http.StatusCreated {
		t.Fatalf("untagged verdict: %d %s", rec.Code, rec.Body)
	}
}
