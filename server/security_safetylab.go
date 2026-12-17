package server

import (
	"net/http"

	"antifox/security/safetylab"
)

// securityRunSafetyLab runs the harmless guard fixtures and returns outcomes.
// Nothing is stored and no tool is started.
func (s *Server) securityRunSafetyLab(w http.ResponseWriter, r *http.Request) {
	if CurrentAccess(r) == nil {
		writeErr(w, http.StatusForbidden, "verified operator required")
		return
	}
	outcomes := safetylab.Run()
	passed := 0
	for _, outcome := range outcomes {
		if outcome.Status == "passed" {
			passed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"outcomes": outcomes, "passed": passed, "failed": len(outcomes) - passed,
	})
}
