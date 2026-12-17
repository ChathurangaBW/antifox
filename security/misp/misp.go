// Package misp performs bounded, read-only MISP attribute searches.
// Fetched attributes are quarantined by the caller; nothing here enables a
// detection or contacts a target.
package misp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// MaxBody bounds one MISP response page.
	MaxBody = 1 << 20
	// MaxPages bounds pagination for one manual or scheduled sync.
	MaxPages = 5
	// MaxAttributes bounds the accumulated attribute list.
	MaxAttributes = 10000
)

// Attribute is the subset of a MISP attribute used for intake.
type Attribute struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Timestamp string `json:"timestamp"`
}

// Client performs bounded MISP REST searches.
type Client struct {
	HTTP *http.Client
}

// NewClient returns a client with a bounded timeout and no redirects.
func NewClient() *Client {
	return &Client{HTTP: &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func searchURL(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid MISP base URL")
	}
	return strings.TrimRight(u.String(), "/") + "/attributes/restSearch", nil
}

// Search reads attributes newer than since (zero means no timestamp filter).
// The MISP credential is sent in the Authorization header and never logged.
func (c *Client) Search(ctx context.Context, baseURL, token string, since time.Time, pageSize int) ([]Attribute, error) {
	if token == "" {
		return nil, errors.New("MISP credential required")
	}
	if pageSize <= 0 || pageSize > 5000 {
		pageSize = 1000
	}
	endpoint, err := searchURL(baseURL)
	if err != nil {
		return nil, err
	}
	if c == nil || c.HTTP == nil {
		c = NewClient()
	}
	var out []Attribute
	for page := 1; page <= MaxPages; page++ {
		request := map[string]any{
			"returnFormat": "json",
			"limit":        pageSize,
			"page":         page,
			"order":        "timestamp asc",
		}
		if !since.IsZero() {
			request["timestamp"] = since.Unix()
		}
		payload, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("MISP server returned HTTP %d", resp.StatusCode)
		}
		if len(body) > MaxBody {
			return nil, errors.New("MISP response exceeds size limit")
		}
		attributes, err := parseAttributes(body)
		if err != nil {
			return nil, err
		}
		out = append(out, attributes...)
		if len(out) > MaxAttributes {
			return nil, errors.New("MISP attribute limit exceeded")
		}
		if len(attributes) < pageSize {
			return out, nil
		}
	}
	return nil, errors.New("MISP pagination exceeds page limit")
}

func parseAttributes(body []byte) ([]Attribute, error) {
	var envelope struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, errors.New("invalid MISP response")
	}
	raw := bytes.TrimSpace(envelope.Response)
	if len(raw) == 0 {
		return nil, errors.New("invalid MISP response")
	}
	switch raw[0] {
	case '{':
		var doc struct {
			Attribute []Attribute `json:"Attribute"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, errors.New("invalid MISP response")
		}
		return doc.Attribute, nil
	case '[':
		var attributes []Attribute
		if err := json.Unmarshal(raw, &attributes); err != nil {
			return nil, errors.New("invalid MISP response")
		}
		return attributes, nil
	default:
		return nil, errors.New("invalid MISP response")
	}
}
