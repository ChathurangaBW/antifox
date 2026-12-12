package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"antifox/db"
)

// toolView adds the availability of a tool in THIS process environment. It is
// deliberately per-instance: a web-profile worker and the portal can have
// different binaries on PATH, so a registry row alone cannot prove a tool runs.
type toolView struct {
	*db.Tool
	Available bool   `json:"available"`
	Profile   string `json:"profile,omitempty"` // node profile, empty when unset
	InProfile bool   `json:"in_profile"`        // false only when a profile is declared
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

var (
	profileOnce  sync.Once
	profileName  string
	profileTools map[string]bool
)

// nodeProfile returns the declared profile and its tool set. A missing profile
// or unreadable profile file yields an empty set, which means "do not hide".
func nodeProfile() (string, map[string]bool) {
	profileOnce.Do(func() {
		profileName = strings.TrimSpace(os.Getenv("ANTIFOX_NODE_PROFILE"))
		if profileName == "" {
			return
		}
		dir := strings.TrimSpace(os.Getenv("ANTIFOX_PROFILE_DIR"))
		if dir == "" {
			dir = "/opt/antifox-deploy/profiles"
		}
		data, err := os.ReadFile(filepath.Join(dir, profileName+".txt"))
		if err != nil {
			return
		}
		profileTools = parseProfileTools(string(data))
	})
	return profileName, profileTools
}

// parseProfileTools reads one-profile-per-line files, ignoring comments/blanks.
func parseProfileTools(data string) map[string]bool {
	set := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		set[line] = true
	}
	return set
}

func toolViews(ts []*db.Tool) []toolView {
	profile, set := nodeProfile()
	out := make([]toolView, 0, len(ts))
	for _, t := range ts {
		v := toolView{Tool: t, Available: toolAvailable(t), Profile: profile, InProfile: true}
		if set != nil && !t.System {
			v.InProfile = set[t.Key]
		}
		out = append(out, v)
	}
	return out
}
