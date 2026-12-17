package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestLocalGatewayPresets(t *testing.T) {
	f := newRBACAuditFixture(t)
	if rec := f.send(http.MethodGet, "/api/llm/presets", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous presets: %d", rec.Code)
	}
	rec := f.send(http.MethodGet, "/api/llm/presets", f.viewT, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("presets: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Presets []struct {
			ID        string `json:"id"`
			Format    string `json:"format"`
			BaseURL   string `json:"base_url"`
			ModelHint string `json:"model_hint"`
		} `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Presets) != 4 {
		t.Fatalf("presets: %+v", body.Presets)
	}
	seen := map[string]bool{}
	for _, preset := range body.Presets {
		if preset.ID == "" || preset.Format != "openai" || preset.ModelHint == "" || seen[preset.ID] {
			t.Fatalf("invalid preset: %+v", preset)
		}
		seen[preset.ID] = true
		parsed, err := url.Parse(preset.BaseURL)
		if err != nil || parsed.Hostname() != "127.0.0.1" || parsed.Scheme != "http" {
			t.Fatalf("preset is not loopback: %+v", preset)
		}
	}
	for _, id := range []string{"ollama", "vllm", "lmstudio", "llamacpp"} {
		if !seen[id] {
			t.Fatalf("missing preset %s", id)
		}
	}
	if strings.Contains(rec.Body.String(), "api_key") || strings.Contains(rec.Body.String(), "token") {
		t.Fatalf("preset response contains credential fields: %s", rec.Body)
	}
}
