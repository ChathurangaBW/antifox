package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"antifox/db"
)

func (s *Server) securityListIntelDecisions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.ListSecurityIntelDecisions()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "intelligence decisions unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": rows})
}

func (s *Server) securityListIntelIndicators(w http.ResponseWriter, r *http.Request) {
	parseID := func(key string) (int64, bool) {
		raw := strings.TrimSpace(r.URL.Query().Get(key))
		if raw == "" {
			return 0, true
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	sourceID, ok := parseID("source_id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid source filter")
		return
	}
	importID, ok := parseID("import_id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid import filter")
		return
	}
	limit, offset := 50, 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 200 {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	rows, total, err := s.m.pg.ListSecurityIntelIndicators(sourceID, importID, limit, offset)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "intelligence indicators unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"indicators": rows, "total": total})
}

// securitySetIndicatorTags replaces review tags on a quarantined indicator.
func (s *Server) securitySetIndicatorTags(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid indicator id")
		return
	}
	var in struct {
		Tags []string `json:"tags"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid tags")
		return
	}
	indicator, err := s.m.pg.SetSecurityIntelIndicatorTags(id, in.Tags, actor.User.ID, actor.User.Username)
	if err != nil {
		writeErr(w, http.StatusConflict, "tags rejected or indicator not found")
		return
	}
	writeJSON(w, http.StatusOK, indicator)
}

func (s *Server) securityImportIntel(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	var in struct {
		SourceID int64  `json:"source_id"`
		Subject  string `json:"subject"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid intelligence import")
		return
	}
	dec, err := s.m.pg.ImportSecurityIntel(in.SourceID, in.Subject, actor.User.ID, actor.User.Username)
	if err != nil {
		writeErr(w, http.StatusConflict, "intelligence import rejected")
		return
	}
	writeJSON(w, http.StatusCreated, dec)
}

func (s *Server) securityIntelVerdict(w http.ResponseWriter, r *http.Request) {
	s.appendIntelDecision(w, r, false)
}

func (s *Server) securityIntelRollback(w http.ResponseWriter, r *http.Request) {
	s.appendIntelDecision(w, r, true)
}

func (s *Server) appendIntelDecision(w http.ResponseWriter, r *http.Request, rollback bool) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid decision id")
		return
	}
	var dec *db.SecurityIntelDecision
	var err error
	if rollback {
		dec, err = s.m.pg.RollbackSecurityIntel(id, actor.User.ID, actor.User.Username)
	} else {
		var in struct {
			Verdict  string `json:"verdict"`
			Override bool   `json:"override"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if err := decode(r, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid verdict")
			return
		}
		dec, err = s.m.pg.RecordSecurityIntelVerdict(id, in.Verdict, actor.User.ID, actor.User.Username, in.Override)
	}
	if errors.Is(err, db.ErrSecurityIntelTagConflict) {
		writeErr(w, http.StatusConflict, "verdict conflicts with indicator tags; resubmit with override")
		return
	}
	if err != nil {
		writeErr(w, http.StatusConflict, "intelligence decision rejected")
		return
	}
	writeJSON(w, http.StatusCreated, dec)
}

// securityPullSource fetches a registered feed once using the sealed token.
// The body is hashed, parsed into quarantined indicators and recorded for
// review; no detection or scheduler is started.
func (s *Server) securityPullSource(w http.ResponseWriter, r *http.Request) {
	actor := CurrentAccess(r)
	if actor == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid source id")
		return
	}
	source, err := s.securitySourceByID(id)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, http.StatusNotFound, "security source not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "security sources unavailable")
		return
	}
	dec, err := s.m.pullSecuritySource(r.Context(), source, actor.User.ID, actor.User.Username, false)
	switch {
	case errors.Is(err, errFeedCollection):
		writeErr(w, http.StatusBadRequest, "TAXII collection not selected")
		return
	case errors.Is(err, errFeedCredential):
		writeErr(w, http.StatusServiceUnavailable, "source credential unavailable")
		return
	case errors.Is(err, errFeedIntake):
		writeErr(w, http.StatusBadGateway, "feed intake failed")
		return
	case errors.Is(err, errFeedParse):
		writeErr(w, http.StatusUnprocessableEntity, "feed could not be parsed")
		return
	case errors.Is(err, errIntelImport):
		writeErr(w, http.StatusConflict, "intelligence import rejected")
		return
	case err != nil:
		writeErr(w, http.StatusServiceUnavailable, "feed pull recording failed")
		return
	}
	if dec == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unchanged": true})
		return
	}
	writeJSON(w, http.StatusCreated, dec)
}

// intakeSubject identifies exactly the bytes that were parsed and reviewed.
func intakeSubject(body []byte) string {
	sum := sha256.Sum256(body)
	return "intake:" + hex.EncodeToString(sum[:])
}

// pullFeed fetches a bounded feed body and returns its quarantine subject
// (SHA-256) plus the body for parsing. Redirects are never followed.
func pullFeed(ctx context.Context, uri, token string) (string, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, uri, nil)
	if err != nil {
		return "", nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, errors.New("feed status")
	}
	sum := sha256.New()
	var body strings.Builder
	n, err := io.Copy(io.MultiWriter(sum, &body), io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return "", nil, err
	}
	if n > 1<<20 {
		return "", nil, errors.New("feed exceeds size limit")
	}
	return "intake:" + hex.EncodeToString(sum.Sum(nil)), []byte(body.String()), nil
}
