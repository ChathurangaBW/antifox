package server

import (
	"encoding/json"
	"os/exec"

	"antifox/db"
)

// toolView adds the availability of a tool in THIS process environment. It is
// deliberately per-instance: a web-profile worker and the portal can have
// different binaries on PATH, so a registry row alone cannot prove a tool runs.
type toolView struct {
	*db.Tool
	Available bool `json:"available"`
}

// toolAvailable reports whether a non-builtin tool's declared binary resolves.
// Builtin tools run in-process. Tools without a declared binary (for example
// http tools) are not marked unavailable, since there is nothing to resolve.
func toolAvailable(t *db.Tool) bool {
	if t.System {
		return true
	}
	var e struct {
		Binary string `json:"binary"`
	}
	if len(t.Exec) > 0 {
		_ = json.Unmarshal(t.Exec, &e)
	}
	if e.Binary == "" {
		return true
	}
	_, err := exec.LookPath(e.Binary)
	return err == nil
}

func toolViews(ts []*db.Tool) []toolView {
	out := make([]toolView, 0, len(ts))
	for _, t := range ts {
		out = append(out, toolView{Tool: t, Available: toolAvailable(t)})
	}
	return out
}
