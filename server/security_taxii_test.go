package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"antifox/db"
)

func TestTAXIISourceDiscoveryAndPull(t *testing.T) {
	f := newRBACAuditFixture(t)
	const token = "fixture-taxii-token"
	mux := http.NewServeMux()
	authorized := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("/api/collections/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		_, _ = w.Write([]byte(`{"collections":[{"id":"c1","title":"Fixture","can_read":true}]}`))
	})
	mux.HandleFunc("/api/collections/c1/objects/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		_, _ = w.Write([]byte(`{"more":false,"objects":[
			{"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.44']"},
			{"type":"domain-name","value":"taxii-fixture.example"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_indicators WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name LIKE 'taxii-fixture-%')`)
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_decisions WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name LIKE 'taxii-fixture-%')`)
		_, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE name LIKE 'taxii-fixture-%'`)
	})

	rec := f.send(http.MethodPost, "/api/v1/security/intel/sources", f.adminT,
		fmt.Sprintf(`{"name":"taxii-fixture-%s","source_type":"taxii","source_uri":%q,"collection_id":"c1","auth_token":%q}`,
			f.suffix, srv.URL+"/api", token))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create source: %d %s", rec.Code, rec.Body)
	}
	var source db.SecuritySource
	if err := json.Unmarshal(rec.Body.Bytes(), &source); err != nil || source.CollectionID != "c1" {
		t.Fatalf("source: %s %v", rec.Body, err)
	}
	discoverPath := fmt.Sprintf("/api/v1/security/intel/sources/%d/discover", source.ID)
	if rec := f.send(http.MethodPost, discoverPath, f.viewT, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer discovery: %d", rec.Code)
	}
	rec = f.send(http.MethodPost, discoverPath, f.adminT, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id":"c1"`) {
		t.Fatalf("discover: %d %s", rec.Code, rec.Body)
	}
	pulled := f.send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/sources/%d/pull", source.ID), f.adminT, "")
	if pulled.Code != http.StatusCreated || !strings.Contains(pulled.Body.String(), `"indicator_count":2`) {
		t.Fatalf("pull: %d %s", pulled.Code, pulled.Body)
	}
	var stored int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM security_intel_indicators WHERE source_id=$1`, source.ID).Scan(&stored); err != nil || stored != 2 {
		t.Fatalf("stored indicators: %d %v", stored, err)
	}
	repulled := f.send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/sources/%d/pull", source.ID), f.adminT, "")
	if repulled.Code != http.StatusCreated || !strings.Contains(repulled.Body.String(), `"indicator_count":0`) {
		t.Fatalf("second pull: %d %s", repulled.Code, repulled.Body)
	}
	collectionPath := fmt.Sprintf("/api/v1/security/intel/sources/%d/collection", source.ID)
	if rec := f.send(http.MethodPut, collectionPath, f.adminT, `{"collection_id":"c1"}`); rec.Code != http.StatusOK {
		t.Fatalf("set collection: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, collectionPath, f.adminT, `{"collection_id":"../escape"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid collection: %d", rec.Code)
	}
}
