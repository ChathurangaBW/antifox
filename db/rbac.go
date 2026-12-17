package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// Multiple Users RBAC Data LayerAntiFox Platform Permissions, based on PostgreSQL + Modular design).

const (
	RBACRoleAdmin            = "admin"
	RBACRoleSecurityAdmin    = "security_admin"
	RBACRoleSecurityOperator = "security_operator"
	RBACRoleApprover         = "approver"
	RBACRoleOperator         = "operator"
	RBACRoleAuditor          = "auditor"
	RBACRoleViewer           = "viewer"

	RBACScopeAll      = "all"
	RBACScopeAssigned = "assigned"
	RBACScopeOwn      = "own"
)

// RBACPermissions —— Platform Permission Directorymodule:action),Press AntiFox Practical module definition.
var RBACPermissions = map[string]string{
	"auth:self":        "Manage your own sessions and passwords",
	"dashboard:read":   "View dashboard overview",
	"task:read":        "View Tasks / Explore the chain. / Session",
	"task:write":       "Create / Control tasks, send dialogue guides",
	"task:delete":      "Delete Task",
	"finding:read":     "View vulnerability findings",
	"finding:write":    "Create / Update bug discovery",
	"finding:delete":   "Remove Hole Discovery",
	"traffic:read":     "View traffic recording",
	"asset:read":       "View Assets / Company",
	"asset:write":      "Create / Import / Sync Asset",
	"asset:delete":     "Delete Assets",
	"llm:read":         "View LLM Configure",
	"llm:write":        "Management LLM Configure & Models",
	"agent:read":       "View Agent Configure",
	"agent:write":      "Management Agent / Phrasing / Trigger",
	"mcp:read":         "View MCP Services",
	"mcp:write":        "Management MCP Services",
	"skill:read":       "View skills",
	"skill:write":      "Create / Update skills",
	"skill:delete":     "Remove Skills",
	"tool:read":        "View Tool",
	"tool:write":       "Management tools / Custom Tools",
	"intercept:read":   "Check the intercept rules. / Approval",
	"intercept:write":  "Regulation of interception rules / Processing and clearance",
	"intercept:policy": "Edit interception rules and tool interception configuration",
	"log:read":         "View Backend Log / Audit",
	"config:read":      "View System Configuration",
	"config:write":     "Modify System Configuration",
	"knowledge:read":   "View knowledge base / Search",
	"knowledge:write":  "Create / Update knowledge base documents, configuration embedder",
	"knowledge:delete": "Delete Knowledge Base Document",
	"report:read":      "View / Download Report, Template and Reporting Settings",
	"report:write":     "Generate reports, manage templates and report settings",
	"report:delete":    "Delete Report / Template",
	"rbac:read":        "View Users / Role / Permissions",
	"rbac:write":       "Manage Users / Role / Permissions",
	"security:read":    "View security policy, intelligence and decisions",
	"security:write":   "Manage security content and validation plans",
	"security:approve": "Approve security changes and releases",
	"security:export":  "Export security audit records",
	"security:admin":   "Manage security accounts and emergency stop",
}

// RBACUser Platform account.
type RBACUser struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"-"`
	Enabled      bool      `json:"enabled"`
	IsBuiltin    bool      `json:"is_builtin"`
	TokenVersion int       `json:"-"` // Reclassified/Disable auto-addition;sign JWT , check the match, the match is invalid
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// RBACRole Roles (compositing) + Resource scope).
type RBACRole struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Scope       string    `json:"scope"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RBACAccess Could not close temporary folder: %s
type RBACAccess struct {
	User        RBACUser        `json:"user"`
	Roles       []RBACRole      `json:"roles"`
	Permissions map[string]bool `json:"permissions"`
	Scope       string          `json:"scope"`
}

func newRBACID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mergeScope(a, b string) string {
	if a == RBACScopeAll || b == RBACScopeAll {
		return RBACScopeAll
	}
	if a == RBACScopeAssigned || b == RBACScopeAssigned {
		return RBACScopeAssigned
	}
	return RBACScopeOwn
}

// RBACNeedsBootstrap No platform users reported (first required migration)/Construction admin).
func (d *DB) RBACNeedsBootstrap() (bool, error) {
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rbac_users`).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// BootstrapRBAC seeds the seven system roles and their permissions.
// If no user and upload adminHash,Use it to build the interior. admin Account number (transfer from old single user password).
func (d *DB) BootstrapRBAC(adminHash string) error {
	now := time.Now()
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Permission Directoryupsert desc;Clear out the old ones. key)
	for key, desc := range RBACPermissions {
		if _, err := tx.Exec(`INSERT INTO rbac_permissions(key, description) VALUES ($1,$2)
			ON CONFLICT (key) DO UPDATE SET description=EXCLUDED.description`, key, desc); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT key FROM rbac_permissions`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return err
		}
		if _, ok := RBACPermissions[k]; !ok {
			stale = append(stale, k)
		}
	}
	rows.Close()
	for _, k := range stale {
		tx.Exec(`DELETE FROM rbac_role_permissions WHERE permission_key=$1`, k) //nolint:errcheck
		tx.Exec(`DELETE FROM rbac_permissions WHERE key=$1`, k)                 //nolint:errcheck
	}

	// System Role
	sysRoles := []RBACRole{
		{ID: RBACRoleAdmin, Name: "Administrator", Description: "Global Management Permissions", Scope: RBACScopeAll, IsSystem: true},
		{ID: RBACRoleSecurityAdmin, Name: "Security Administrator", Description: "Manage and approve security policy and validation", Scope: RBACScopeAll, IsSystem: true},
		{ID: RBACRoleSecurityOperator, Name: "Security Operator", Description: "Manage security content without approval rights", Scope: RBACScopeAssigned, IsSystem: true},
		{ID: RBACRoleApprover, Name: "Approver", Description: "Review and approve security changes without editing them", Scope: RBACScopeAssigned, IsSystem: true},
		{ID: RBACRoleOperator, Name: "Operator", Description: "The day-to-day secure workflow is performed and accounts and core configuration cannot be managed", Scope: RBACScopeAssigned, IsSystem: true},
		{ID: RBACRoleAuditor, Name: "Auditor", Description: "Read-only audit, monitoring and assets", Scope: RBACScopeAll, IsSystem: true},
		{ID: RBACRoleViewer, Name: "Read-only users", Description: "Read-only view of authorized resources", Scope: RBACScopeAssigned, IsSystem: true},
	}
	for _, r := range sysRoles {
		if _, err := tx.Exec(`INSERT INTO rbac_roles(id,name,description,scope,is_system,created_at,updated_at)
			VALUES ($1,$2,$3,$4,true,$5,$5)
			ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, scope=EXCLUDED.scope, is_system=true, updated_at=EXCLUDED.updated_at`,
			r.ID, r.Name, r.Description, r.Scope, now); err != nil {
			return err
		}
	}

	// System role authorization: definitive reconstruction
	if _, err := tx.Exec(`DELETE FROM rbac_role_permissions WHERE role_id IN ($1,$2,$3,$4,$5,$6,$7)`,
		RBACRoleAdmin, RBACRoleSecurityAdmin, RBACRoleSecurityOperator, RBACRoleApprover,
		RBACRoleOperator, RBACRoleAuditor, RBACRoleViewer); err != nil {
		return err
	}
	for key := range RBACPermissions {
		// admin:All
		if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, RBACRoleAdmin, key); err != nil {
			return err
		}
		if strings.HasPrefix(key, "security:") {
			var roles []string
			switch key {
			case "security:read":
				roles = []string{RBACRoleSecurityAdmin, RBACRoleSecurityOperator, RBACRoleApprover,
					RBACRoleOperator, RBACRoleAuditor, RBACRoleViewer}
			case "security:write":
				roles = []string{RBACRoleSecurityAdmin, RBACRoleSecurityOperator}
			case "security:approve":
				roles = []string{RBACRoleSecurityAdmin, RBACRoleApprover}
			case "security:export":
				roles = []string{RBACRoleSecurityAdmin, RBACRoleAuditor}
			}
			for _, rid := range roles {
				if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, rid, key); err != nil {
					return err
				}
			}
			continue
		}
		if key == "intercept:policy" {
			// Preserve the baseline administrator/operator editing workflow.
			// The already-designated security admin/operator roles also retain
			// their policy-editing ability; custom roles never receive it by default.
			for _, rid := range []string{RBACRoleOperator, RBACRoleSecurityAdmin, RBACRoleSecurityOperator} {
				if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, rid, key); err != nil {
					return err
				}
			}
			continue
		}
		isRead := strings.HasSuffix(key, ":read")
		switch {
		case key == "auth:self":
			for _, rid := range []string{RBACRoleSecurityAdmin, RBACRoleSecurityOperator, RBACRoleApprover,
				RBACRoleOperator, RBACRoleAuditor, RBACRoleViewer} {
				if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, rid, key); err != nil {
					return err
				}
			}
		case isRead:
			// All system roles can read existing modules; mutations are assigned below.
			for _, rid := range []string{RBACRoleSecurityAdmin, RBACRoleSecurityOperator, RBACRoleApprover,
				RBACRoleOperator, RBACRoleAuditor, RBACRoleViewer} {
				if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, rid, key); err != nil {
					return err
				}
			}
		case strings.HasPrefix(key, "rbac:"), strings.HasPrefix(key, "config:"), strings.HasPrefix(key, "llm:"):
			// Account and core configuration management remain admin-only.
		default:
			// Security admins/operators may perform normal operations, but an
			// approver may only vote on security changes, never create them.
			for _, rid := range []string{RBACRoleOperator, RBACRoleSecurityAdmin, RBACRoleSecurityOperator} {
				if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, rid, key); err != nil {
					return err
				}
			}
		}
	}

	// Synchronising folder admin(Move old password)
	var userCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM rbac_users`).Scan(&userCount); err != nil {
		return err
	}
	if userCount == 0 && strings.TrimSpace(adminHash) != "" {
		id := "admin"
		if _, err := tx.Exec(`INSERT INTO rbac_users(id,username,display_name,password_hash,enabled,is_builtin,created_at,updated_at)
			VALUES ($1,'admin','Administrator',$2,true,true,$3,$3)`, id, adminHash, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO rbac_user_roles(user_id,role_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, RBACRoleAdmin); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanRBACUser(row interface{ Scan(...any) error }) (*RBACUser, error) {
	var u RBACUser
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Enabled, &u.IsBuiltin, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return nil, err
	}
	return &u, nil
}

const rbacUserCols = `id,username,display_name,password_hash,enabled,is_builtin,token_version,created_at,updated_at`

func (d *DB) GetRBACUserByUsername(username string) (*RBACUser, error) {
	username = strings.TrimSpace(strings.ToLower(username))
	if username == "" {
		return nil, sql.ErrNoRows
	}
	return scanRBACUser(d.QueryRow(`SELECT `+rbacUserCols+` FROM rbac_users WHERE username=$1`, username))
}

func (d *DB) GetRBACUserByID(id string) (*RBACUser, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, sql.ErrNoRows
	}
	return scanRBACUser(d.QueryRow(`SELECT `+rbacUserCols+` FROM rbac_users WHERE id=$1`, id))
}

// ResolveRBACAccess Parsing the role of a user + Permissions + Synthesis scope.
func (d *DB) ResolveRBACAccess(userID string) (*RBACAccess, error) {
	u, err := d.GetRBACUserByID(userID)
	if err != nil {
		return nil, err
	}
	acc := &RBACAccess{User: *u, Permissions: map[string]bool{}, Scope: RBACScopeOwn}
	rows, err := d.Query(`SELECT r.id,r.name,r.description,r.scope,r.is_system,r.created_at,r.updated_at
		FROM rbac_roles r JOIN rbac_user_roles ur ON ur.role_id=r.id WHERE ur.user_id=$1 ORDER BY r.is_system DESC, r.name`, userID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r RBACRole
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Scope, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		acc.Roles = append(acc.Roles, r)
		acc.Scope = mergeScope(acc.Scope, r.Scope)
	}
	rows.Close()
	prows, err := d.Query(`SELECT DISTINCT rp.permission_key FROM rbac_role_permissions rp
		JOIN rbac_user_roles ur ON ur.role_id=rp.role_id WHERE ur.user_id=$1`, userID)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var k string
		if err := prows.Scan(&k); err != nil {
			return nil, err
		}
		acc.Permissions[k] = true
	}
	return acc, prows.Err()
}

func (d *DB) ListRBACUsers() ([]RBACUser, error) {
	rows, err := d.Query(`SELECT ` + rbacUserCols + ` FROM rbac_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RBACUser
	for rows.Next() {
		u, err := scanRBACUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (d *DB) ListRBACUserRoleIDs(userID string) ([]string, error) {
	rows, err := d.Query(`SELECT role_id FROM rbac_user_roles WHERE user_id=$1 ORDER BY role_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (d *DB) CreateRBACUser(username, displayName, passwordHash string, enabled bool, roleIDs []string, audits ...AuditEntry) (*RBACUser, error) {
	username = strings.TrimSpace(strings.ToLower(username))
	if username == "" || passwordHash == "" {
		return nil, errors.New("Username and password must be filled")
	}
	id := newRBACID()
	now := time.Now()
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO rbac_users(id,username,display_name,password_hash,enabled,is_builtin,created_at,updated_at)
		VALUES ($1,$2,$3,$4,$5,false,$6,$6)`, id, username, strings.TrimSpace(displayName), passwordHash, enabled, now); err != nil {
		return nil, err
	}
	for _, rid := range roleIDs {
		if rid = strings.TrimSpace(rid); rid != "" {
			if _, err := tx.Exec(`INSERT INTO rbac_user_roles(user_id,role_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, rid); err != nil {
				return nil, err
			}
		}
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetRBACUserByID(id)
}

func (d *DB) UpdateRBACUser(userID, displayName string, enabled *bool, roleIDs *[]string, audits ...AuditEntry) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return errors.New("Missing users ID")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if enabled != nil {
		// When account number is disabled token_version+1,Issued token(Not until it automatically expires.
		bump := ""
		if !*enabled {
			bump = ",token_version=token_version+1"
		}
		if _, err := tx.Exec(`UPDATE rbac_users SET display_name=$1,enabled=$2`+bump+`,updated_at=now() WHERE id=$3`, strings.TrimSpace(displayName), *enabled, userID); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(`UPDATE rbac_users SET display_name=$1,updated_at=now() WHERE id=$2`, strings.TrimSpace(displayName), userID); err != nil {
			return err
		}
	}
	if roleIDs != nil {
		if _, err := tx.Exec(`DELETE FROM rbac_user_roles WHERE user_id=$1`, userID); err != nil {
			return err
		}
		for _, rid := range *roleIDs {
			if rid = strings.TrimSpace(rid); rid != "" {
				if _, err := tx.Exec(`INSERT INTO rbac_user_roles(user_id,role_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, userID, rid); err != nil {
					return err
				}
			}
		}
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) UpdateRBACUserPassword(userID, passwordHash string, audits ...AuditEntry) error {
	if strings.TrimSpace(userID) == "" || passwordHash == "" {
		return errors.New("Missing arguments")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// token_version+1:Reclassification is the cancellation of all previously issued by the user JWT(Old token The next request is denied.
	if _, err := tx.Exec(`UPDATE rbac_users SET password_hash=$1,token_version=token_version+1,updated_at=now() WHERE id=$2`, passwordHash, userID); err != nil {
		return err
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) DeleteRBACUser(userID string, audits ...AuditEntry) error {
	userID = strings.TrimSpace(userID)
	if userID == "" || userID == "admin" {
		return errors.New("The user cannot delete")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM rbac_users WHERE id=$1 AND is_builtin=false`, userID); err != nil {
		return err
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return err
	}
	return tx.Commit()
}

// ----- Role -----

func (d *DB) ListRBACRoles() ([]RBACRole, error) {
	rows, err := d.Query(`SELECT id,name,description,scope,is_system,created_at,updated_at FROM rbac_roles ORDER BY is_system DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RBACRole
	for rows.Next() {
		var r RBACRole
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Scope, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetRBACRoleByID(id string) (*RBACRole, error) {
	var r RBACRole
	err := d.QueryRow(`SELECT id,name,description,scope,is_system,created_at,updated_at FROM rbac_roles WHERE id=$1`, strings.TrimSpace(id)).
		Scan(&r.ID, &r.Name, &r.Description, &r.Scope, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (d *DB) ListRBACRolePermissionKeys(roleID string) ([]string, error) {
	rows, err := d.Query(`SELECT permission_key FROM rbac_role_permissions WHERE role_id=$1 ORDER BY permission_key`, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// UpsertRBACRole New/Update self-defined roles (systemic roles are not subject to change).
func (d *DB) UpsertRBACRole(id, name, description, scope string, permKeys []string, audits ...AuditEntry) (*RBACRole, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("Role name cannot be empty")
	}
	if scope != RBACScopeAll && scope != RBACScopeAssigned && scope != RBACScopeOwn {
		scope = RBACScopeAssigned
	}
	id = strings.TrimSpace(id)
	if id == "" {
		id = newRBACID()
	}
	now := time.Now()
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var isSystem bool
	err = tx.QueryRow(`SELECT is_system FROM rbac_roles WHERE id=$1 FOR UPDATE`, id).Scan(&isSystem)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if isSystem {
		return nil, errors.New("System Role Not Editable")
	}
	res, err := tx.Exec(`INSERT INTO rbac_roles(id,name,description,scope,is_system,created_at,updated_at)
		VALUES ($1,$2,$3,$4,false,$5,$5)
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, scope=EXCLUDED.scope, updated_at=EXCLUDED.updated_at
		WHERE rbac_roles.is_system=false`,
		id, name, strings.TrimSpace(description), scope, now)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, errors.New("System Role Not Editable")
	}
	if _, err := tx.Exec(`DELETE FROM rbac_role_permissions WHERE role_id=$1`, id); err != nil {
		return nil, err
	}
	for _, k := range permKeys {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		if _, ok := RBACPermissions[k]; !ok {
			return nil, errors.New("Unknown permissions: " + k)
		}
		if _, err := tx.Exec(`INSERT INTO rbac_role_permissions(role_id,permission_key) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, k); err != nil {
			return nil, err
		}
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetRBACRoleByID(id)
}

func (d *DB) DeleteRBACRole(id string, audits ...AuditEntry) error {
	id = strings.TrimSpace(id)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var isSystem bool
	err = tx.QueryRow(`SELECT is_system FROM rbac_roles WHERE id=$1 FOR UPDATE`, id).Scan(&isSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if isSystem {
		return errors.New("System roles cannot be deleted")
	}
	if _, err := tx.Exec(`DELETE FROM rbac_roles WHERE id=$1 AND is_system=false`, id); err != nil {
		return err
	}
	if err := insertAuditsTx(tx, audits); err != nil {
		return err
	}
	return tx.Commit()
}
