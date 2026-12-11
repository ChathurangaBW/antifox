package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"antifox/agent"
	"antifox/db"
	"antifox/report"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

func (s *Server) taskGoalOutcomes(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	outcomes, err := readTaskGoalOutcomes(t.Store)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "goal outcomes unavailable")
		return
	}
	writeJSON(w, http.StatusOK, outcomes)
}

func readTaskGoalOutcomes(store *db.ExplorationStore) ([]report.GoalOutcome, error) {
	nodes, err := store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	outcomes := make([]report.GoalOutcome, 0, len(nodes))
	for i := len(nodes) - 1; i >= 0; i-- {
		node := nodes[i]
		var payload struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(node.Payload, &payload)
		outcomes = append(outcomes, report.GoalOutcome{
			ID: i64s(node.ID), Text: strings.TrimSpace(payload.Text), State: node.State,
		})
	}
	return outcomes, nil
}

func snapshotTaskGoals(t *Task) *report.GoalSnapshot {
	outcomes, err := readTaskGoalOutcomes(t.Store)
	interrupted, _ := t.Store.HasInterruptedWork()
	return &report.GoalSnapshot{
		Outcomes: outcomes, TaskStatus: t.Status, ReadFailed: err != nil, Interrupted: interrupted,
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter — it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var specs []goalSpec
	if cfg, ok := s.goalsLLMConfig(t); ok {
		for _, g := range agent.DecomposeGoals(ctx, cfg, t.Goal, t.Description, emit) {
			if strings.TrimSpace(g.Text) != "" {
				specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
			}
		}
	}
	if len(specs) == 0 {
		// No rule-based splitting: use the raw task goal verbatim as a single goal
		// (only reached on an LLM error — normal runs get real decomposed goals).
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM goal decomposition returned no output; using the original goal as a single goal", t.ID)
			specs = []goalSpec{{Text: g}}
		}
	}
	origin, _ := t.Store.OriginFactID()
	for _, g := range specs {
		payload := map[string]any{"text": g.Text}
		if g.VulnClass != "" {
			payload["vulnclass"] = g.VulnClass
		}
		id, _ := t.Store.AddNode(db.KindGoal, payload, 0, "open", "system", nil)
		if origin > 0 && id > 0 {
			_ = t.Store.Link(origin, db.RelSpawns, id) // goals descend from the task root (origin fact)
		}
	}
	return specs
}

// goalsLLMConfig resolves the LLM config for goal decomposition: the task's pinned
// profile if any, else the global active profile (same source the engine runs on).
func (s *Server) goalsLLMConfig(t *Task) (agent.Config, bool) {
	if t != nil && t.LLMProfileID != nil {
		if cfg, ok := s.loadProfileConfig(*t.LLMProfileID); ok {
			return cfg, true
		}
	}
	if cfg, ok := s.loadLLMConfig(); ok {
		return cfg, true
	}
	// No saved profile: use the environment config the engine itself runs on.
	// Without this, an environment-only deployment never decomposed goals and
	// every task fell back to its raw goal text as a single goal.
	return s.envLLM, s.envLLMOK
}
