// Package taxii performs bounded TAXII 2.1 discovery and object fetches.
// It only reads intelligence collections; fetched content is parsed into
// quarantine by the caller and never activates a detection.
package taxii

import (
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
	// Accept is the TAXII 2.1 media type.
	Accept = "application/taxii+json;version=2.1"
	// MaxBody bounds one page and the accumulated object body.
	MaxBody = 1 << 20
	// MaxPages bounds pagination for one manual pull.
	MaxPages = 5
	// MaxCollections bounds a discovery response.
	MaxCollections = 1000
)

// Collection is one TAXII collection advertised by an API root.
type Collection struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	CanRead  bool   `json:"can_read"`
	CanWrite bool   `json:"can_write"`
}

// Client returns the HTTP client used for TAXII requests: bounded timeout and
// no redirect following.
func Client() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateAPIBase accepts only an absolute http(s) API root without userinfo.
func ValidateAPIBase(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid TAXII API root")
	}
	return u, nil
}

func collectionsURL(apiRoot string) (string, error) {
	u, err := ValidateAPIBase(apiRoot)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/") + "/collections/", nil
}

// ObjectsURL builds a collection objects URL from a validated API root.
func ObjectsURL(apiRoot, collectionID string) (string, error) {
	if collectionID == "" || len(collectionID) > 256 || strings.ContainsAny(collectionID, "/\\?#%") {
		return "", errors.New("invalid TAXII collection id")
	}
	base, err := collectionsURL(apiRoot)
	if err != nil {
		return "", err
	}
	return base + url.PathEscape(collectionID) + "/objects/", nil
}

// ObjectsURLSince adds a validated added_after cursor.
func ObjectsURLSince(apiRoot, collectionID, addedAfter string) (string, error) {
	base, err := ObjectsURL(apiRoot, collectionID)
	if err != nil || addedAfter == "" {
		return base, err
	}
	if _, err := time.Parse(time.RFC3339, addedAfter); err != nil {
		return "", errors.New("invalid TAXII added_after cursor")
	}
	return base + "?added_after=" + url.QueryEscape(addedAfter), nil
}

// Discover lists collections under an API root.
func Discover(ctx context.Context, client *http.Client, apiRoot, token string) ([]Collection, error) {
	target, err := collectionsURL(apiRoot)
	if err != nil {
		return nil, err
	}
	body, err := get(ctx, client, target, token)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Collections []Collection `json:"collections"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("invalid TAXII discovery response")
	}
	if len(doc.Collections) > MaxCollections {
		return nil, errors.New("TAXII discovery response too large")
	}
	out := make([]Collection, 0, len(doc.Collections))
	for _, coll := range doc.Collections {
		if coll.ID == "" || len(coll.ID) > 256 {
			continue
		}
		out = append(out, coll)
	}
	return out, nil
}

// FetchObjects reads a collection with bounded pagination. Pages must stay on
// the API root's origin.
func FetchObjects(ctx context.Context, client *http.Client, apiRoot, collectionID, token string) ([]byte, error) {
	return FetchObjectsSince(ctx, client, apiRoot, collectionID, token, "")
}

// FetchObjectsSince is FetchObjects with an added_after cursor.
func FetchObjectsSince(ctx context.Context, client *http.Client, apiRoot, collectionID, token, addedAfter string) ([]byte, error) {
	target, err := ObjectsURLSince(apiRoot, collectionID, addedAfter)
	if err != nil {
		return nil, err
	}
	origin, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	var out []byte
	for page := 0; page < MaxPages; page++ {
		body, err := get(ctx, client, target, token)
		if err != nil {
			return nil, err
		}
		if len(out)+len(body)+1 > MaxBody {
			return nil, errors.New("TAXII objects exceed size limit")
		}
		out = append(out, body...)
		out = append(out, '\n')
		var envelope struct {
			More bool   `json:"more"`
			Next string `json:"next"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, errors.New("invalid TAXII objects response")
		}
		if !envelope.More {
			return out, nil
		}
		if envelope.Next == "" {
			return nil, errors.New("TAXII pagination missing next token")
		}
		next, err := origin.Parse(envelope.Next)
		if err != nil || next.Scheme != origin.Scheme || next.Host != origin.Host || next.User != nil {
			return nil, errors.New("TAXII pagination changed origin")
		}
		target = next.String()
	}
	return nil, errors.New("TAXII pagination exceeds page limit")
}

func get(ctx context.Context, client *http.Client, target, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", Accept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("TAXII server returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBody {
		return nil, errors.New("TAXII response exceeds size limit")
	}
	return body, nil
}
