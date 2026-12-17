package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"antifox/db"
)

func TestSecurityIntelImportVerdictRollbackAndPull(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-intake-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("198.51.100.77\nevil[.]synthetic.example\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n"))
	}))
	t.Cleanup(feed.Close)
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	var admin, viewer *db.RBACUser
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM security_intel_indicators WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name IN ('synthetic-intel-decision-fixture','synthetic-intel-pull-fixture'))`)
		_, _ = m.pg.Exec(`DELETE FROM security_intel_decisions WHERE actor_id IN
			(SELECT id FROM rbac_users WHERE username LIKE 'intel-decision-%')`)
		if admin != nil {
			_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE category='security'
				AND detail->>'actor_id'=$1`, admin.ID)
		}
		_, _ = m.pg.Exec(`DELETE FROM sec_sources WHERE name IN ('synthetic-intel-decision-fixture','synthetic-intel-pull-fixture')`)
		if admin != nil {
			_ = m.pg.DeleteRBACUser(admin.ID)
		}
		if viewer != nil {
			_ = m.pg.DeleteRBACUser(viewer.ID)
		}
		_ = m.Close()
	})
	s := New(context.Background(), m, t.TempDir(), dataDir)
	admin, err = m.pg.CreateRBACUser("intel-decision-admin", "", "synthetic-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	viewer, err = m.pg.CreateRBACUser("intel-decision-viewer", "", "synthetic-hash", true, []string{db.RBACRoleViewer})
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
	created := send(http.MethodPost, "/api/v1/security/intel/sources", adminToken,
		fmt.Sprintf(`{"name":"synthetic-intel-decision-fixture","source_type":"http","source_uri":%q,"auth_token":"synthetic-intake-token"}`, feed.URL))
	if created.Code != http.StatusCreated {
		t.Fatalf("source: %d %s", created.Code, created.Body.String())
	}
	var source db.SecuritySource
	if err := json.Unmarshal(created.Body.Bytes(), &source); err != nil {
		t.Fatal(err)
	}
	if rec := send(http.MethodPost, "/api/v1/security/intel/imports", viewerToken,
		fmt.Sprintf(`{"source_id":%d,"subject":"fixture.indicator"}`, source.ID)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer import: %d", rec.Code)
	}
	imported := send(http.MethodPost, "/api/v1/security/intel/imports", adminToken,
		fmt.Sprintf(`{"source_id":%d,"subject":"fixture.indicator"}`, source.ID))
	if imported.Code != http.StatusCreated || !strings.Contains(imported.Body.String(), `"quarantine"`) {
		t.Fatalf("import: %d %s", imported.Code, imported.Body.String())
	}
	var imp db.SecurityIntelDecision
	if err := json.Unmarshal(imported.Body.Bytes(), &imp); err != nil {
		t.Fatal(err)
	}
	verdict := send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/decisions/%d/verdict", imp.ID), adminToken, `{"verdict":"deny"}`)
	if verdict.Code != http.StatusCreated || !strings.Contains(verdict.Body.String(), `"deny"`) {
		t.Fatalf("verdict: %d %s", verdict.Code, verdict.Body.String())
	}
	var denied db.SecurityIntelDecision
	if err := json.Unmarshal(verdict.Body.Bytes(), &denied); err != nil {
		t.Fatal(err)
	}
	if rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/decisions/%d/verdict", imp.ID), adminToken, `{"verdict":"allow"}`); rec.Code != http.StatusConflict {
		t.Fatalf("stale verdict: %d", rec.Code)
	}
	rolled := send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/decisions/%d/rollback", denied.ID), adminToken, "")
	if rolled.Code != http.StatusCreated || !strings.Contains(rolled.Body.String(), `"rolled_back"`) {
		t.Fatalf("rollback: %d %s", rolled.Code, rolled.Body.String())
	}
	pulled := send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/sources/%d/pull", source.ID), adminToken, "")
	if pulled.Code != http.StatusCreated || !strings.Contains(pulled.Body.String(), `"subject":"intake:`) ||
		!strings.Contains(pulled.Body.String(), `"indicator_count":3`) ||
		strings.Contains(pulled.Body.String(), "synthetic-intake-token") ||
		strings.Contains(pulled.Body.String(), "198.51.100.77") {
		t.Fatalf("pull leaked body or token: %d %s", pulled.Code, pulled.Body.String())
	}
	var stored int
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_intel_indicators WHERE source_id=$1`, source.ID).Scan(&stored); err != nil || stored != 3 {
		t.Fatalf("quarantined indicators: %d %v", stored, err)
	}
	// A second pull of the same body creates a review decision but stores no
	// duplicate indicators.
	repulled := send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/sources/%d/pull", source.ID), adminToken, "")
	if repulled.Code != http.StatusCreated || !strings.Contains(repulled.Body.String(), `"indicator_count":0`) {
		t.Fatalf("second pull: %d %s", repulled.Code, repulled.Body.String())
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_intel_indicators WHERE source_id=$1`, source.ID).Scan(&stored); err != nil || stored != 3 {
		t.Fatalf("duplicate indicators stored: %d %v", stored, err)
	}
	var pulledDecision db.SecurityIntelDecision
	if err := json.Unmarshal(pulled.Body.Bytes(), &pulledDecision); err != nil {
		t.Fatal(err)
	}
	indicatorPath := fmt.Sprintf("/api/v1/security/intel/indicators?source_id=%d&limit=2", source.ID)
	rec := send(http.MethodGet, indicatorPath, viewerToken, "")
	var indicatorPage struct {
		Indicators []db.SecurityIntelIndicator `json:"indicators"`
		Total      int                         `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &indicatorPage); rec.Code != http.StatusOK ||
		err != nil || indicatorPage.Total != 3 || len(indicatorPage.Indicators) != 2 {
		t.Fatalf("indicator page: %d %s %v", rec.Code, rec.Body, err)
	}
	rec = send(http.MethodGet, fmt.Sprintf("/api/v1/security/intel/indicators?import_id=%d", pulledDecision.ID), viewerToken, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &indicatorPage); rec.Code != http.StatusOK ||
		err != nil || indicatorPage.Total != 3 {
		t.Fatalf("indicators by import: %d %s %v", rec.Code, rec.Body, err)
	}
	for _, invalid := range []string{"limit=abc", "limit=201", "offset=-1", "source_id=nope"} {
		if rec := send(http.MethodGet, "/api/v1/security/intel/indicators?"+invalid, viewerToken, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid indicator filter %q: %d", invalid, rec.Code)
		}
	}
	listed := send(http.MethodGet, "/api/v1/security/intel/decisions", viewerToken, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"quarantine"`) {
		t.Fatalf("list: %d %s", listed.Code, listed.Body.String())
	}
	exported := send(http.MethodGet, "/api/v1/security/audit/export", adminToken, "")
	if exported.Code != http.StatusOK ||
		!strings.Contains(exported.Body.String(), `"intel_imported"`) ||
		!strings.Contains(exported.Body.String(), `"intel_verdict"`) ||
		!strings.Contains(exported.Body.String(), `"intel_rolled_back"`) ||
		strings.Contains(exported.Body.String(), "synthetic-intake-token") {
		t.Fatalf("audit export: %d %s", exported.Code, exported.Body.String())
	}
	// An audit failure must abort the mutation, not leave an unaudited import.
	restore := blockAuditCategory(t, m, "security")
	failed := send(http.MethodPost, "/api/v1/security/intel/imports", adminToken,
		fmt.Sprintf(`{"source_id":%d,"subject":"audit-failure-fixture"}`, source.ID))
	if failed.Code != http.StatusConflict {
		t.Fatalf("audit failure accepted: %d", failed.Code)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_intel_decisions
		WHERE source_id=$1 AND subject='audit-failure-fixture'`, source.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unaudited import persisted: %d %v", count, err)
	}
	restore()
}

func TestFeedHashRejectsRedirectAndOversizedResponse(t *testing.T) {
	var followed atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer redirect.Close()
	if _, _, err := pullFeed(context.Background(), redirect.URL, "synthetic-token"); err == nil {
		t.Fatal("redirect was accepted")
	}
	if followed.Load() {
		t.Fatal("redirect destination was contacted")
	}
	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", (1<<20)+1)))
	}))
	defer oversized.Close()
	if _, _, err := pullFeed(context.Background(), oversized.URL, ""); err == nil {
		t.Fatal("oversized body silently truncated into an accepted hash")
	}
}
