package server

// Human-grade .docx report: async pipeline (AI narrative + python-docx) layered
// on top of the existing Markdown quick-view. POST /generate kicks off generation,
// GET /status polls, GET /download serves the finished file. All per-task, in-memory.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"antifox/db"
	"antifox/report"
)

type reportJob struct {
	Status    string    `json:"status"` // generating | done | failed
	Filename  string    `json:"filename,omitempty"`
	Error     string    `json:"error,omitempty"`
	StartedAt time.Time `json:"started_at"`
	path      string    // absolute path (not serialized)
}

// POST /api/report/generate?task=&company=&client=&title= — start async docx build.
func (s *Server) generateReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	if j := s.reportJobs[t.ID]; j != nil && j.Status == "generating" {
		snap := *j // copy under lock; the goroutine mutates *j concurrently
		s.reportMu.Unlock()
		writeJSON(w, 200, snap)
		return
	}
	job := &reportJob{Status: "generating", StartedAt: time.Now()}
	s.reportJobs[t.ID] = job
	snap := *job
	s.reportMu.Unlock()

	in := s.buildReportInput(t, r.URL.Query())
	taskID := t.ID
	taskDesc := t.Description
	actor, ip := auditActor(r), clientIP(r)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) // ""/docx | md
	go func() {
		var outPath string
		var reportID int64
		var err error
		stage := "render"
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("report generation panic: %v", rec)
			}
			detail := map[string]any{"task_id": taskID}
			if err != nil {
				if outPath != "" {
					if e := os.Remove(outPath); e != nil && !os.IsNotExist(e) {
						log.Printf("[report] task=%s cleanup failed: %v", taskID, e)
					}
				}
				detail["stage"] = stage
				log.Printf("[report] task=%s stage=%s failed: %v", taskID, stage, err)
				s.m.pg.RecordAudit(actor, "report", "generate_report", "fail", ip, "Report generation failed", detail)
			} else {
				detail["report_id"] = reportID
				log.Printf("[report] task=%s report=%d saved", taskID, reportID)
				s.m.pg.RecordAudit(actor, "report", "generate_report", "success", ip, "Report saved", detail)
			}
			// Publish a terminal state only after storage and the audit attempt.
			s.reportMu.Lock()
			defer s.reportMu.Unlock()
			if err != nil {
				job.Status = "failed"
				job.Error = "Report generation failed during " + stage
				return
			}
			job.Status = "done"
			job.path = outPath
			job.Filename = filepath.Base(outPath)
		}()
		if format == "md" || format == "markdown" {
			outPath, err = report.GenerateMarkdownFile(s.ctx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		} else {
			outPath, err = report.GenerateDocx(s.ctx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		}
		if err != nil {
			return
		}
		stage = "storage"
		fi, err := os.Stat(outPath)
		if err != nil {
			return
		}
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil {
			return
		}
		reportID, err = s.m.pg.AddReport(tid, taskDesc, filepath.Base(outPath), outPath, fi.Size(), in.CompanyName)
	}()
	writeJSON(w, 202, snap)
}

// GET /api/report/status?task= — poll async generation state.
func (s *Server) reportStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	if job == nil {
		s.reportMu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	snap := *job // copy under lock; the goroutine may be mutating *job
	s.reportMu.Unlock()
	writeJSON(w, 200, snap)
}

// GET /api/report/download?task= — stream the finished .docx.
func (s *Server) downloadReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	var status, path, filename string
	if job != nil {
		status, path, filename = job.Status, job.path, job.Filename
	}
	s.reportMu.Unlock()
	if job == nil || status != "done" || path == "" {
		writeErr(w, 404, "Report not produced")
		return
	}
	w.Header().Set("Content-Type", reportContentType(path))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeFile(w, r, path)
}

// reportContentType Download the report by extension MIME(Support .docx / .md / .zip[MD Delivery package]).
func reportContentType(path string) string {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".zip"):
		return "application/zip"
	case strings.HasSuffix(strings.ToLower(path), ".md"):
		return "text/markdown; charset=utf-8"
	default:
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
}

// buildReportInput flattens the task's confirmed findings + global asset counts
// into the report input, with optional query overrides for the cover metadata.
func (s *Server) buildReportInput(t *Task, q map[string][]string) *report.GenInput {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	// Optional named template: preset cover/org metadata + default language.
	var tmpl *db.ReportTemplate
	if tid, _ := strconv.ParseInt(get("template_id"), 10, 64); tid > 0 {
		tmpl, _ = s.m.pg.GetReportTemplate(tid)
	}
	locale := get("locale") // "" | zh-CN | zh-TW | en-US
	if locale == "" && tmpl != nil {
		locale = tmpl.Locale
	}
	// Only reuse the persisted (Chinese) enrichment for zh-CN reports; for zh-TW/
	// en-US we regenerate per-finding so the whole report is in the target language.
	reuseEnrichment := locale == "" || strings.EqualFold(locale, "zh-CN")
	// Optional subset: ?finding_ids=12,15,18 selects specific findings (node IDs).
	idFilter := parseInt64Set(get("finding_ids"))

	nodes, _ := t.Store.ListByKind(db.KindFinding, 500)
	findings := make([]report.FindingInput, 0, len(nodes))
	var findingNodeIDs []int64
	for _, n := range nodes {
		if idFilter != nil && !idFilter[n.ID] {
			continue
		}
		var p struct {
			VulnClass string `json:"vulnclass"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
			Reproduction json.RawMessage `json:"reproduction"` // Structural reproduction of local records(Empty)
		}
		_ = json.Unmarshal(n.Payload, &p)
		fi := report.FindingInput{
			NodeID:    n.ID,
			VulnClass: p.VulnClass, Severity: p.Severity, Summary: p.Summary,
			PoC: p.Evidence.PoC, CreatedAt: n.CreatedAt,
			Reproduction: p.Reproduction, // authoritative test_process — rendered verbatim, AI skips rebuild
		}
		fi.Review, _ = s.m.pg.FindingReviewHistory(n.ID)
		// Reuse persisted enrichment (from the findings page "AI Analysis") so the report
		// is consistent with what the user reviewed and skips a redundant LLM call.
		if enr, _ := s.m.pg.GetFindingEnrichment(n.ID); enr != nil {
			if reuseEnrichment {
				fi.Enrichment = reportEnrichmentFromDB(enr)
			}
			if strings.TrimSpace(enr.Severity) != "" {
				fi.Severity = enr.Severity // honor human severity override (language-agnostic)
			}
		}
		// No persisted enrichment to reuse (fresh finding, or zh-TW/en-US
		// regeneration) → ground the on-the-fly narrative in the real work
		// transcript, same as the findings-page "AI Analysis".
		if fi.Enrichment == nil {
			fi.Transcript = s.m.pg.FindingSourceTranscript(n.ID, 40000)
		}
		findings = append(findings, fi)
		findingNodeIDs = append(findingNodeIDs, n.ID)
	}
	var issueGroups *int
	if primary, err := s.m.pg.FindingPrimaries(findingNodeIDs); err == nil {
		groups := make(map[int64]struct{}, len(findingNodeIDs))
		for _, id := range findingNodeIDs {
			if root := primary[id]; root != 0 {
				id = root
			}
			groups[id] = struct{}{}
		}
		count := len(groups)
		issueGroups = &count
	}
	counts := map[string]int{}
	if a := s.m.Assets(); a != nil {
		if c, err := a.CountsByType(); err == nil {
			counts = c
		}
	}
	// Project name(Cover/Title)Do not describe it as a whole.——Otherwise, the user will write down the target system list.
	// The description will be inserted on the cover."Project name", Break cover.(The whole story is a mess when it's heading.). Full description is different. Scope Hello? AI.
	project := defaultStrSrv(t.Name, "Penetration Testing Project")
	if len([]rune(project)) > 40 { // Name is abnormally long.(Error filling list)→ Back,Don't blow up the cover.
		project = "Penetration Testing Project"
	}

	// Resolve org-level cover metadata. Precedence: explicit query param >
	// selected template > singleton report settings > built-in default.
	rs, _ := s.m.pg.GetReportSettings()
	var personnel []report.PersonInput
	companyName, companyEn, cvss, logoRel := "", "", "3.1", ""
	if rs != nil {
		_ = json.Unmarshal(rs.Personnel, &personnel)
		companyName, companyEn = rs.CompanyName, rs.CompanyNameEn
		cvss = defaultStrSrv(rs.CVSSVersion, "3.1")
		logoRel = rs.LogoPath
	}
	if tmpl != nil {
		if strings.TrimSpace(tmpl.CompanyName) != "" {
			companyName = tmpl.CompanyName
		}
		if strings.TrimSpace(tmpl.CompanyNameEn) != "" {
			companyEn = tmpl.CompanyNameEn
		}
		cvss = defaultStrSrv(tmpl.CVSSVersion, cvss)
		if strings.TrimSpace(tmpl.LogoPath) != "" {
			logoRel = tmpl.LogoPath
		}
		var tp []report.PersonInput
		if json.Unmarshal(tmpl.Personnel, &tp) == nil && len(tp) > 0 {
			personnel = tp
		}
	}
	logoPath := ""
	if strings.TrimSpace(logoRel) != "" {
		logoPath = filepath.Join(s.dataDir, logoRel) // stored relative → absolute for python
	}
	return &report.GenInput{
		CompanyName:   defaultStrSrv(get("company"), companyName),
		CompanyNameEn: companyEn,
		ClientName:    get("client"),
		ProjectName:   defaultStrSrv(get("project"), project),
		Scope:         strings.TrimSpace(t.Description), // Complete list of target systems/Scope→Hello? AI Description,No cover.

		ReportTitle: get("title"), // empty → BuildDoc applies locale-aware "<project> <Reporting term>"
		Version:     defaultStrSrv(get("version"), "V1.0"),
		Locale:      defaultStrSrv(locale, "zh-CN"),
		CVSSVersion: cvss,
		LogoPath:    logoPath,
		Personnel:   personnel,
		Findings:    findings,
		Goals:       snapshotTaskGoals(t),
		IssueGroups: issueGroups,
		AssetCounts: counts,
		SkillDir:    s.skillDir,
		DataDir:     s.dataDir, // Internal desensitization for client reporting scratch Path
	}
}

func defaultStrSrv(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// parseInt64Set parses "12,15,18" into a set. Returns nil when empty so callers
// treat "no filter" as "all findings".
func parseInt64Set(csv string) map[int64]bool {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	set := map[int64]bool{}
	for _, p := range strings.Split(csv, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}
