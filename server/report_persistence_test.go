package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"antifox/db"
)

func TestReportPersistenceFailure(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_TEST_DSN")
	if dsn == "" {
		t.Skip("ANTIFOX_TEST_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	// Shadow only this connection's tables; never change shared constraints.
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec(`
		CREATE TEMP TABLE reports (LIKE public.reports INCLUDING DEFAULTS);
		CREATE TEMP TABLE audit_logs (LIKE public.audit_logs INCLUDING DEFAULTS);
		CREATE TEMP SEQUENCE fixture_ids;
		ALTER TABLE pg_temp.reports ALTER COLUMN id SET DEFAULT nextval('pg_temp.fixture_ids');
		ALTER TABLE pg_temp.audit_logs ALTER COLUMN id SET DEFAULT nextval('pg_temp.fixture_ids');
		ALTER TABLE pg_temp.reports ADD CONSTRAINT reject_fixture CHECK (company <> 'Reject')
	`); err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "99", Name: "Offline sample", Store: pg.Exploration(-1)}
	s := &Server{
		ctx: context.Background(), dataDir: t.TempDir(), reportJobs: make(map[string]*reportJob),
		m: &Manager{pg: pg, tasks: map[string]*Task{task.ID: task}},
	}
	generate := func(company string) reportJob {
		t.Helper()
		w := httptest.NewRecorder()
		s.generateReport(w, httptest.NewRequest("POST", "/api/report/generate?task=99&format=md&company="+company, nil))
		if w.Code != 202 {
			t.Fatalf("generate: %d %s", w.Code, w.Body)
		}
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			w = httptest.NewRecorder()
			s.reportStatus(w, httptest.NewRequest("GET", "/api/report/status?task=99", nil))
			var job reportJob
			if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
				t.Fatal(err)
			}
			if job.Status != "generating" {
				t.Logf("%s: status=%s filename=%q error=%q", company, job.Status, job.Filename, job.Error)
				return job
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("report did not finish")
		return reportJob{}
	}
	first := generate("Save")
	if first.Status != "done" || first.Filename == "" {
		t.Fatal("expected a saved report")
	}
	rows, err := pg.ListReports(10)
	if err != nil || len(rows) != 1 || rows[0].Filename != first.Filename {
		t.Fatalf("done before persistence: rows=%v err=%v", rows, err)
	}
	original, err := os.ReadFile(rows[0].Path)
	if err != nil || len(original) == 0 {
		t.Fatalf("missing saved document: %v", err)
	}
	failed := generate("Reject")
	if failed.Status != "failed" || failed.Error == "" || failed.Filename != "" {
		t.Fatal("rejected insert must fail the job without publishing a filename")
	}
	w := httptest.NewRecorder()
	s.downloadReport(w, httptest.NewRequest("GET", "/api/report/download?task=99", nil))
	if w.Code != 404 {
		t.Fatalf("failed job download returned %d", w.Code)
	}
	files, err := filepath.Glob(filepath.Join(s.dataDir, "reports", "*.zip"))
	if err != nil || len(files) != 1 || files[0] != rows[0].Path {
		t.Fatalf("unexpected artifacts: %v, %v", files, err)
	}
	after, err := os.ReadFile(rows[0].Path)
	if err != nil || string(after) != string(original) {
		t.Fatal("failed attempt damaged the previous report")
	}
	events, total, err := pg.ListAuditLogs("report", "", "generate_report", "", 10, 0)
	if err != nil || total != 2 || len(events) != 2 || events[0].Result != "fail" || events[1].Result != "success" {
		t.Fatalf("unexpected report audit events: %+v, %v", events, err)
	}
	t.Logf("failed download=%d; original intact; audit=%s,%s", w.Code, events[1].Result, events[0].Result)
}
