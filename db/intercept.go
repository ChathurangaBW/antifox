package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// InterceptRule is one row of intercept_rules.
type InterceptRule struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	Priority       int        `json:"priority"`
	MatchTarget    string     `json:"match_target"`
	MatchType      string     `json:"match_type"`
	Pattern        string     `json:"pattern"`
	Action         string     `json:"action"`
	Message        string     `json:"message"`
	TimeoutEnabled bool       `json:"timeout_enabled"`
	TimeoutSeconds int        `json:"timeout_seconds"`
	TimeoutAction  string     `json:"timeout_action"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// InterceptPending is one row of intercept_pending.
type InterceptPending struct {
	ID             int64           `json:"id"`
	RuleID         *int64          `json:"rule_id"`
	ConversationID *int64          `json:"conversation_id"`
	TaskID         *string         `json:"task_id"`
	AgentName      string          `json:"agent_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Status         string          `json:"status"`
	DecidedAt      *time.Time      `json:"decided_at"`
	CreatedAt      time.Time       `json:"created_at"`
}

const interceptRuleCols = `id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at, expires_at`

func scanInterceptRule(row interface{ Scan(...any) error }) (InterceptRule, error) {
	var r InterceptRule
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority,
		&r.MatchTarget, &r.MatchType, &r.Pattern, &r.Action, &r.Message,
		&r.TimeoutEnabled, &r.TimeoutSeconds, &r.TimeoutAction,
		&r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt)
	return r, err
}

// ListInterceptRules returns all rules ordered by priority DESC then id.
func (d *DB) ListInterceptRules() ([]InterceptRule, error) {
	rows, err := d.Query(`SELECT ` + interceptRuleCols + ` FROM intercept_rules ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptRule
	for rows.Next() {
		r, err := scanInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateInterceptRule inserts a new rule.
func (d *DB) CreateInterceptRule(name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	row := d.QueryRow(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING `+interceptRuleCols,
		name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction)
	return scanInterceptRule(row)
}

// UpdateInterceptRule replaces all editable fields of an existing rule.
func (d *DB) UpdateInterceptRule(id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	row := d.QueryRow(`
UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
WHERE id=$1
RETURNING `+interceptRuleCols,
		id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction)
	return scanInterceptRule(row)
}

// DeleteInterceptRule removes a rule.
func (d *DB) DeleteInterceptRule(id int64) error {
	_, err := d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id)
	return err
}

// ToggleInterceptRule flips the enabled state of a rule.
func (d *DB) ToggleInterceptRule(id int64, enabled bool) error {
	_, err := d.Exec(`UPDATE intercept_rules SET enabled=$2 WHERE id=$1`, id, enabled)
	return err
}

// CreateInterceptPending inserts a pending approval record and returns its ID.
// convID == 0 → conversation_id stored as NULL (background task).
// taskID == "" → task_id stored as NULL.
func (d *DB) CreateInterceptPending(ruleID, convID int64, taskID, agentName, toolName string, input []byte) (int64, error) {
	raw := json.RawMessage(input)
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var convIDPtr *int64
	if convID != 0 {
		convIDPtr = &convID
	}
	// A zero rule id means the request was raised by the taint gate rather than
	// a configured rule; the column is nullable and has a foreign key.
	var ruleIDPtr *int64
	if ruleID != 0 {
		ruleIDPtr = &ruleID
	}
	var taskIDPtr *string
	if taskID != "" {
		taskIDPtr = &taskID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw).Scan(&id)
	return id, err
}

const interceptPendingCols = `id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, decided_at, created_at`

func scanInterceptPending(s interface{ Scan(...any) error }, p *InterceptPending) error {
	return s.Scan(&p.ID, &p.RuleID, &p.ConversationID, &p.TaskID, &p.AgentName,
		&p.ToolName, &p.ToolInput, &p.Status, &p.DecidedAt, &p.CreatedAt)
}

// ListPendingIntercepts returns all unresolved approval requests, newest first.
func (d *DB) ListPendingIntercepts() ([]InterceptPending, error) {
	rows, err := d.Query(`SELECT ` + interceptPendingCols + ` FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptPending
	for rows.Next() {
		var p InterceptPending
		if err := scanInterceptPending(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetInterceptPending returns one pending record (nil if absent).
func (d *DB) GetInterceptPending(id int64) (*InterceptPending, error) {
	var p InterceptPending
	err := scanInterceptPending(
		d.QueryRow(`SELECT `+interceptPendingCols+` FROM intercept_pending WHERE id=$1`, id),
		&p,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// InterceptApprovalRow is intercept_pending enriched with conversation and rule info.
type InterceptApprovalRow struct {
	InterceptPending
	ConvTitle    string `json:"conv_title"`
	ConvAgentKey string `json:"conv_agent_key"`
	RuleName     string `json:"rule_name"`
}

func scanInterceptApprovalRow(rows interface{ Scan(...any) error }, r *InterceptApprovalRow) error {
	return rows.Scan(
		&r.ID, &r.RuleID, &r.ConversationID, &r.TaskID, &r.AgentName,
		&r.ToolName, &r.ToolInput, &r.Status, &r.DecidedAt, &r.CreatedAt,
		&r.ConvTitle, &r.ConvAgentKey, &r.RuleName,
	)
}

const approvalRowSelect = `
SELECT ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
       ip.tool_name, ip.tool_input, ip.status, ip.decided_at, ip.created_at,
       COALESCE(c.title,'') AS conv_title,
       COALESCE(c.agent_key,'') AS conv_agent_key,
       COALESCE(ir.name,'') AS rule_name
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`

// ListAllIntercepts returns up to limit intercept_pending rows (newest first)
// joined with conversation and rule info.
func (d *DB) ListAllIntercepts(limit int) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` ORDER BY ip.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTaskIntercepts returns all intercept_pending rows for a specific task (newest first).
func (d *DB) ListTaskIntercepts(taskID string) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` WHERE ip.task_id=$1 ORDER BY ip.created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// insertInterceptAudit writes the security audit row in the mutation's
// transaction, so a failed audit insert also rolls back the mutation.
func insertInterceptAudit(tx *sql.Tx, a AuditEntry, action, message string, detail map[string]any) error {
	a.Category = "security"
	a.Action = action
	a.Message = message
	a.Detail = detail
	return insertAuditTx(tx, a)
}

// CreateInterceptRuleAudited creates a rule and its audit row atomically.
func (d *DB) CreateInterceptRuleAudited(a AuditEntry, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	if err := a.validateActor(); err != nil {
		return InterceptRule{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return InterceptRule{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rule, err := scanInterceptRule(tx.QueryRow(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING `+interceptRuleCols,
		name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction))
	if err != nil {
		return InterceptRule{}, err
	}
	if err := insertInterceptAudit(tx, a, "intercept_rule_created", "intercept rule created",
		map[string]any{"rule_id": rule.ID, "name": rule.Name, "action": rule.Action, "enabled": rule.Enabled}); err != nil {
		return InterceptRule{}, err
	}
	return rule, tx.Commit()
}

// UpdateInterceptRuleAudited replaces a rule and records the change atomically.
func (d *DB) UpdateInterceptRuleAudited(a AuditEntry, id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	if err := a.validateActor(); err != nil {
		return InterceptRule{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return InterceptRule{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rule, err := scanInterceptRule(tx.QueryRow(`
UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
WHERE id=$1
RETURNING `+interceptRuleCols,
		id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction))
	if err != nil {
		return InterceptRule{}, err
	}
	if err := insertInterceptAudit(tx, a, "intercept_rule_updated", "intercept rule updated",
		map[string]any{"rule_id": rule.ID, "name": rule.Name, "action": rule.Action, "enabled": rule.Enabled}); err != nil {
		return InterceptRule{}, err
	}
	return rule, tx.Commit()
}

// DeleteInterceptRuleAudited deletes a rule and records the change atomically.
// A missing rule remains a no-op, matching the existing endpoint contract.
func (d *DB) DeleteInterceptRuleAudited(a AuditEntry, id int64) error {
	if err := a.validateActor(); err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var deleted int64
	err = tx.QueryRow(`DELETE FROM intercept_rules WHERE id=$1 RETURNING id`, id).Scan(&deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if err := insertInterceptAudit(tx, a, "intercept_rule_deleted", "intercept rule deleted",
		map[string]any{"rule_id": deleted}); err != nil {
		return err
	}
	return tx.Commit()
}

// ToggleInterceptRuleAudited enables/disables a rule and records the change atomically.
func (d *DB) ToggleInterceptRuleAudited(a AuditEntry, id int64, enabled bool) error {
	if err := a.validateActor(); err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var toggled int64
	err = tx.QueryRow(`UPDATE intercept_rules SET enabled=$2 WHERE id=$1 RETURNING id`, id, enabled).Scan(&toggled)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if err := insertInterceptAudit(tx, a, "intercept_rule_toggled", "intercept rule toggled",
		map[string]any{"rule_id": toggled, "enabled": enabled}); err != nil {
		return err
	}
	return tx.Commit()
}

// DecideInterceptPendingAudited persists an approval decision and its audit row
// atomically. A missing pending row remains a no-op, matching the endpoint.
func (d *DB) DecideInterceptPendingAudited(a AuditEntry, id int64, status string) error {
	if err := a.validateActor(); err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var ruleID *int64
	var toolName string
	err = tx.QueryRow(`UPDATE intercept_pending SET status=$2, decided_at=NOW()
		WHERE id=$1 RETURNING rule_id, tool_name`, id, status).Scan(&ruleID, &toolName)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if err := insertInterceptAudit(tx, a, "intercept_decision", "pending intercept decided",
		map[string]any{"pending_id": id, "decision": status, "rule_id": ruleID, "tool_name": toolName}); err != nil {
		return err
	}
	return tx.Commit()
}

// SetInterceptEnabledToolsAudited persists the tool scope and its audit row atomically.
func (d *DB) SetInterceptEnabledToolsAudited(a AuditEntry, tools []string) error {
	if err := a.validateActor(); err != nil {
		return err
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ('intercept_enabled_tools', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, string(raw)); err != nil {
		return err
	}
	if err := insertInterceptAudit(tx, a, "intercept_tool_config", "intercept tool scope changed",
		map[string]any{"enabled_tools": tools, "count": len(tools)}); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrInterceptRuleNotFound reports a mutation of an absent rule.
var ErrInterceptRuleNotFound = errors.New("intercept rule not found")

// SetInterceptRuleExpiryAudited sets or clears a rule expiry and records the
// change in the same transaction. Expired rules stop matching but are retained
// for review.
func (d *DB) SetInterceptRuleExpiryAudited(a AuditEntry, id int64, expiresAt *time.Time) error {
	if id <= 0 || (expiresAt != nil && !expiresAt.After(time.Now())) {
		return errors.New("intercept expiry must be in the future")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	err = tx.QueryRow(`UPDATE intercept_rules SET expires_at=$2 WHERE id=$1 RETURNING name`, id, expiresAt).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInterceptRuleNotFound
	}
	if err != nil {
		return err
	}
	detail := map[string]any{"rule_id": id, "name": name}
	if expiresAt != nil {
		detail["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	if err := insertInterceptAudit(tx, a, "intercept_rule_expiry", "intercept rule expiry changed", detail); err != nil {
		return err
	}
	return tx.Commit()
}
