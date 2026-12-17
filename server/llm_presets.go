package server

import "net/http"

// localGatewayPreset fills the OpenAI-compatible profile form for a local
// model gateway. Presets are static metadata: selecting one contacts nothing.
type localGatewayPreset struct {
	ID        string `json:"id"`
	Format    string `json:"format"`
	BaseURL   string `json:"base_url"`
	ModelHint string `json:"model_hint"`
}

// All addresses are loopback; no credential is implied.
var localGatewayPresets = []localGatewayPreset{
	{ID: "ollama", Format: "openai", BaseURL: "http://127.0.0.1:11434/v1", ModelHint: "llama3.1"},
	{ID: "vllm", Format: "openai", BaseURL: "http://127.0.0.1:8000/v1", ModelHint: "your-model"},
	{ID: "lmstudio", Format: "openai", BaseURL: "http://127.0.0.1:1234/v1", ModelHint: "your-model"},
	{ID: "llamacpp", Format: "openai", BaseURL: "http://127.0.0.1:8080/v1", ModelHint: "your-model"},
}

// llmPresets lists local gateway defaults for the profile form.
func (s *Server) llmPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": localGatewayPresets})
}
