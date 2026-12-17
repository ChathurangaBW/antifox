package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"antifox/db"
	"antifox/security/intel"
	"antifox/security/misp"
	"antifox/security/taxii"
)

const (
	// feedPullInterval is the minimum time between scheduled pulls per source.
	feedPullInterval = 5 * time.Minute
	// feedPassLimit bounds one scheduler pass.
	feedPassLimit = 10
	// feedPullTimeout bounds one source fetch and import.
	feedPullTimeout = 30 * time.Second
)

var (
	errFeedCollection = errors.New("TAXII collection not selected")
	errFeedCredential = errors.New("source credential unavailable")
	errFeedIntake     = errors.New("feed intake failed")
	errFeedParse      = errors.New("feed could not be parsed")
	errIntelImport    = errors.New("intelligence import rejected")
)

// feedSchedulerInterval is opt-in: scheduling runs only when
// ANTIFOX_FEED_SCHEDULER_INTERVAL is a duration of at least 30s.
func feedSchedulerInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ANTIFOX_FEED_SCHEDULER_INTERVAL"))
	if raw == "" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 30*time.Second {
		return 0
	}
	return d
}

// startFeedScheduler runs due pulls until the manager closes. It never
// executes a tool: pulls only store quarantined review data.
func (m *Manager) startFeedScheduler(interval time.Duration) {
	stop := make(chan struct{})
	m.feedStop = stop
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				m.RunDueFeedPass(context.Background())
			}
		}
	}()
}

// RunDueFeedPass pulls each due enabled source once. A failing source is
// recorded and does not abort the rest of the pass.
func (m *Manager) RunDueFeedPass(ctx context.Context) (pulled, failed int) {
	sources, err := m.pg.ListDueSecuritySources(feedPullInterval, feedPassLimit)
	if err != nil {
		return 0, 0
	}
	for i := range sources {
		if ctx.Err() != nil {
			break
		}
		if _, err := m.pullSecuritySource(ctx, &sources[i], "system", "system", true); err != nil {
			failed++
		} else {
			pulled++
		}
	}
	return pulled, failed
}

// pullSecuritySource fetches, parses and quarantines one source. It holds the
// feed lock so a manual pull and a scheduler pass cannot interleave. When
// skipUnchanged is set, an unchanged HTTP feed or an empty TAXII page only
// records its cursor and status.
func (m *Manager) pullSecuritySource(ctx context.Context, source *db.SecuritySource,
	actorID, actorName string, skipUnchanged bool) (*db.SecurityIntelDecision, error) {
	m.feedPullMu.Lock()
	defer m.feedPullMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, feedPullTimeout)
	defer cancel()
	token, err := m.SourceAuthToken(source.ID)
	if err != nil {
		return nil, errFeedCredential
	}
	started := time.Now().UTC()
	var body []byte
	var subject string
	if source.SourceType == "taxii" {
		if source.CollectionID == "" {
			return nil, errFeedCollection
		}
		addedAfter := ""
		if skipUnchanged && source.Cursor != "" {
			if _, err := time.Parse(time.RFC3339, source.Cursor); err == nil {
				addedAfter = source.Cursor
			}
		}
		body, err = taxii.FetchObjectsSince(ctx, taxii.Client(), source.SourceURI, source.CollectionID, token, addedAfter)
		if err != nil {
			m.recordPullFailure(source, err)
			return nil, errFeedIntake
		}
		subject = intakeSubject(body)
	} else if source.SourceType == "misp" {
		since := time.Time{}
		if skipUnchanged && source.Cursor != "" {
			if parsed, err := time.Parse(time.RFC3339, source.Cursor); err == nil {
				since = parsed
			}
		}
		attrs, err := misp.NewClient().Search(ctx, source.SourceURI, token, since, 1000)
		if err != nil {
			m.recordPullFailure(source, err)
			return nil, errFeedIntake
		}
		body, err = mispAttributeDocument(attrs)
		if err != nil {
			m.recordPullFailure(source, err)
			return nil, errFeedParse
		}
		subject = intakeSubject(body)
	} else {
		subject, body, err = pullFeed(ctx, source.SourceURI, token)
		if err != nil {
			m.recordPullFailure(source, err)
			return nil, errFeedIntake
		}
		if skipUnchanged && subject == source.Cursor {
			_ = m.pg.RecordSecuritySourcePull(source.ID, source.Cursor, "unchanged", "")
			return nil, nil
		}
	}
	parsed, err := intel.Parse(body)
	if err != nil {
		m.recordPullFailure(source, err)
		return nil, errFeedParse
	}
	nextCursor := subject
	if source.SourceType == "taxii" || source.SourceType == "misp" {
		nextCursor = started.Format(time.RFC3339)
	}
	if skipUnchanged && len(parsed) == 0 {
		_ = m.pg.RecordSecuritySourcePull(source.ID, nextCursor, "unchanged", "")
		return nil, nil
	}
	indicators := make([]db.IntelIndicator, 0, len(parsed))
	for _, ind := range parsed {
		indicators = append(indicators, db.IntelIndicator{Kind: ind.Kind, Value: ind.Value})
	}
	dec, err := m.pg.ImportSecurityIntelIndicators(source.ID, subject, actorID, actorName, indicators)
	if err != nil {
		m.recordPullFailure(source, err)
		return nil, errIntelImport
	}
	if err := m.pg.RecordSecuritySourcePull(source.ID, nextCursor, "success", ""); err != nil {
		return dec, err
	}
	return dec, nil
}

// recordPullFailure keeps the prior cursor and stores a bounded error string.
// Callers never include the sealed credential in the error.
func (m *Manager) recordPullFailure(source *db.SecuritySource, err error) {
	msg := err.Error()
	if len(msg) > 256 {
		msg = msg[:256]
	}
	_ = m.pg.RecordSecuritySourcePull(source.ID, source.Cursor, "failed", msg)
}

// mispAttributeDocument converts MISP attributes into the document shape
// understood by the shared indicator parser.
func mispAttributeDocument(attrs []misp.Attribute) ([]byte, error) {
	list := make([]map[string]any, 0, len(attrs))
	for _, attr := range attrs {
		list = append(list, map[string]any{"type": attr.Type, "value": attr.Value})
	}
	return json.Marshal(map[string]any{"Attribute": list})
}
