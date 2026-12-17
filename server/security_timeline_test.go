package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"antifox/db"
)

func timelineStatus(t *testing.T, f *rbacAuditFixture) (verified bool, segments int) {
	t.Helper()
	rec := f.send(http.MethodGet, "/api/v1/security/timeline", f.viewT, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("timeline status: %d %s", rec.Code, rec.Body)
	}
	var status struct {
		Segments []db.SecurityTimelineSegment `json:"segments"`
		Verified bool                         `json:"verified"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	return status.Verified, len(status.Segments)
}

func TestSecurityTimelineSealAndTamper(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM security_timeline_segments`) })
	insert := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if _, err := f.m.pg.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
				VALUES ($1,'security','timeline_fixture','success','fixture',$2::jsonb)`,
				f.admin.Username, fmt.Sprintf(`{"i":%d}`, i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert(3)
	if rec := f.send(http.MethodPost, "/api/v1/security/timeline/seal", f.viewT, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer seal: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, "/api/v1/security/timeline/seal", f.adminT, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("seal: %d %s", rec.Code, rec.Body)
	}
	var segment db.SecurityTimelineSegment
	if err := json.Unmarshal(rec.Body.Bytes(), &segment); err != nil || segment.AuditCount < 3 || segment.Hash == "" {
		t.Fatalf("segment: %s %v", rec.Body, err)
	}
	if verified, segments := timelineStatus(t, f); !verified || segments != 1 {
		t.Fatalf("fresh chain verified=%t segments=%d", verified, segments)
	}

	// Concurrent seals must serialize into one valid chain.
	insert(2)
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/security/timeline/seal", nil)
			req.Header.Set("Authorization", "Bearer "+f.adminT)
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusCreated && code != http.StatusConflict {
			t.Fatalf("concurrent seal: %d", code)
		}
	}
	if verified, _ := timelineStatus(t, f); !verified {
		t.Fatal("concurrent seals broke the chain")
	}

	// Editing a covered audit row must be detected.
	if _, err := f.m.pg.Exec(`UPDATE audit_logs SET message='tampered' WHERE id=
		(SELECT head_audit_id FROM security_timeline_segments ORDER BY id DESC LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	if verified, _ := timelineStatus(t, f); verified {
		t.Fatal("tampered audit row still verified")
	}
}
