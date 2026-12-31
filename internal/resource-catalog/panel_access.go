package resourcecatalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

// PanelMembership is an online identity result, not a caller-supplied group
// list. A non-nil empty Groups means verified absence of group membership.
type PanelMembership struct {
	Principal Principal
	Groups    []string
}

type PanelMembershipSource interface {
	ResolvePanelMembership(context.Context, Principal) (PanelMembership, error)
}

// PanelEntitlement is current IAM evidence, never a final access decision.
// Blank scopes preserve the original unbound role/grant scope; only the owning
// policy may interpret it. Tool-scoped grants must not become resource grants.
type PanelEntitlement struct {
	Tenant, ID, Kind, Subject, Resource, Environment, Project string
	Role                                                      string
	RoleRevision                                              int64
	Actions                                                   []string
	Tool, Approval, Consumption, InputDigest                  string
}

type PanelEntitlementTarget struct{ Resource, Project string }

type PanelEntitlementRead interface {
	ReadPanelEntitlements(context.Context, Principal, []string, []PanelEntitlementTarget) (map[PanelEntitlementTarget][]PanelEntitlement, error)
}

// PanelEntitlementPolicy is the owning policy's live evaluation of the source
// system ACL, delegation, approval binding, resource revision, action mapping
// and filter permissions. Neither IAM evidence nor membership alone can allow
// any action. The caller must separately supply this authority.
type PanelEntitlementPolicy interface {
	CheckPanelFilters(context.Context, Principal, PanelQuery, []PanelEntitlement) error
	EvaluatePanelAccess(context.Context, Principal, PanelScope, []PanelCatalogRecord, map[PanelEntitlementTarget][]PanelEntitlement) (map[string]PanelDecision, error)
}

type livePanelAccess struct {
	members PanelMembershipSource
	read    PanelEntitlementRead
	policy  PanelEntitlementPolicy
}

func NewLivePanelAccess(members PanelMembershipSource, read PanelEntitlementRead, policy PanelEntitlementPolicy) (PanelAccessDecisions, error) {
	if members == nil || read == nil || policy == nil {
		return nil, errors.New("panel access requires live membership, entitlement reader and owning policy")
	}
	return &livePanelAccess{members, read, policy}, nil
}

func validEntitlementPrincipal(p Principal) bool {
	return panelID(p.Tenant) && panelID(p.Environment) && validText(p.Subject, 512) && panelID(p.ScopeRevision) && (p.Project == "" || panelID(p.Project))
}

func (s *livePanelAccess) evidence(ctx context.Context, p Principal, targets []PanelEntitlementTarget) (map[PanelEntitlementTarget][]PanelEntitlement, error) {
	if !validEntitlementPrincipal(p) {
		return nil, Unauthorized
	}
	membership, err := s.members.ResolvePanelMembership(ctx, p)
	if err != nil {
		return nil, PolicyDown
	}
	if membership.Principal != p || membership.Groups == nil || len(membership.Groups) > 4096 {
		return nil, PolicyDown
	}
	subjects := append([]string{p.Subject}, membership.Groups...)
	seen := make(map[string]bool, len(subjects))
	for _, subject := range subjects {
		if !validText(subject, 512) || seen[subject] {
			return nil, PolicyDown
		}
		seen[subject] = true
	}
	rows, err := s.read.ReadPanelEntitlements(ctx, p, subjects, slices.Clone(targets))
	if err != nil || len(rows) != len(targets) {
		return nil, PolicyDown
	}
	total := 0
	for _, target := range targets {
		list, ok := rows[target]
		total += len(list)
		if !ok || list == nil || total > 10000 {
			return nil, PolicyDown
		}
		for _, row := range list {
			if row.Tenant != p.Tenant || !seen[row.Subject] || (row.Resource != "" && row.Resource != target.Resource) ||
				(row.Environment != "" && row.Environment != p.Environment) || (row.Project != "" && row.Project != target.Project) ||
				!validPanelEntitlement(row) {
				return nil, PolicyDown
			}
		}
	}
	return rows, nil
}

var entitlementDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validPanelEntitlement(v PanelEntitlement) bool {
	if !panelUUID.MatchString(v.ID) || len(v.Actions) == 0 || !validPanelRefs(v.Actions) {
		return false
	}
	switch v.Kind {
	case "ROLE":
		return panelUUID.MatchString(v.Role) && v.RoleRevision > 0 && v.Tool == "" && v.Approval == "" && v.Consumption == "" && v.InputDigest == ""
	case "GRANT":
		return v.Role == "" && v.RoleRevision == 0 && panelUUID.MatchString(v.Resource) && v.Environment != "" && len(v.Actions) == 1 && validText(v.Approval, 256) && validText(v.Consumption, 256) && entitlementDigest.MatchString(v.InputDigest)
	default:
		return false
	}
}

func (s *livePanelAccess) AuthorizePanelFilters(ctx context.Context, p Principal, q PanelQuery) error {
	if q.Environment != p.Environment || (p.Project != "" && q.Project != p.Project) {
		return Forbidden
	}
	target := PanelEntitlementTarget{Project: q.Project}
	rows, err := s.evidence(ctx, p, []PanelEntitlementTarget{target})
	if err != nil {
		return err
	}
	return s.policy.CheckPanelFilters(ctx, p, q, rows[target])
}

func (s *livePanelAccess) DecidePanelAccess(ctx context.Context, p Principal, scope PanelScope, records []PanelCatalogRecord) (map[string]PanelDecision, error) {
	if scope.Environment != p.Environment {
		return nil, Forbidden
	}
	if len(records) > 100 {
		return nil, PolicyDown
	}
	targets := make([]PanelEntitlementTarget, 0, len(records))
	seen := map[string]bool{}
	for _, row := range records {
		if !panelID(row.Ref.ID) || !panelID(row.Ref.Revision) || seen[row.Ref.ID] || row.Tenant != p.Tenant || row.Environment != p.Environment || (p.Project != "" && row.Project != p.Project) {
			return nil, PolicyDown
		}
		seen[row.Ref.ID] = true
		targets = append(targets, PanelEntitlementTarget{row.Ref.ID, row.Project})
	}
	rows, err := s.evidence(ctx, p, targets)
	if err != nil {
		return nil, err
	}
	decisions, err := s.policy.EvaluatePanelAccess(ctx, p, scope, slices.Clone(records), rows)
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(records) {
		return nil, PolicyDown
	}
	for _, row := range records {
		v, ok := decisions[row.Ref.ID]
		if !ok || v.Ref != row.Ref || v.ScopeRevision != p.ScopeRevision {
			return nil, PolicyDown
		}
	}
	return decisions, nil
}

// PostgresPanelEntitlements is an authorization-domain reader for conditional
// deployments of the IAM schema. Use a dedicated view-only pool; do not pass it
// into control-plane-api or provision it alongside an existing authority.
type PostgresPanelEntitlements struct{ db *sql.DB }

func NewPostgresPanelEntitlements(db *sql.DB) (*PostgresPanelEntitlements, error) {
	if db == nil {
		return nil, errors.New("authorization reader database required")
	}
	return &PostgresPanelEntitlements{db}, nil
}

func (s *PostgresPanelEntitlements) ReadPanelEntitlements(ctx context.Context, p Principal, subjects []string, targets []PanelEntitlementTarget) (map[PanelEntitlementTarget][]PanelEntitlement, error) {
	if !validEntitlementPrincipal(p) || len(subjects) == 0 || len(subjects) > 4097 || subjects[0] != p.Subject || len(targets) > 100 {
		return nil, PolicyDown
	}
	seen := map[string]bool{}
	for _, subject := range subjects {
		if !validText(subject, 512) || seen[subject] {
			return nil, PolicyDown
		}
		seen[subject] = true
	}
	out := make(map[PanelEntitlementTarget][]PanelEntitlement, len(targets))
	for _, target := range targets {
		if (target.Resource != "" && !panelUUID.MatchString(target.Resource)) || (target.Project != "" && !panelID(target.Project)) || (p.Project != "" && target.Project != p.Project) {
			return nil, PolicyDown
		}
		if _, exists := out[target]; exists {
			return nil, PolicyDown
		}
		out[target] = []PanelEntitlement{}
	}
	encoded, err := json.Marshal(subjects)
	if err != nil {
		return nil, PolicyDown
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, PolicyDown
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('control_plane.tenant_id',$1,true),set_config('iam_panel.environment_ref',$2,true),set_config('iam_panel.subjects',$3,true)`, p.Tenant, p.Environment, string(encoded)); err != nil {
		return nil, PolicyDown
	}
	total := 0
	for _, target := range targets {
		rows, err := tx.QueryContext(ctx, `SELECT tenant_id,evidence_id::text,evidence_kind,subject_ref,coalesce(resource_ref::text,''),coalesce(environment_ref,''),coalesce(project_ref,''),coalesce(role_ref,''),coalesce(role_revision,0),actions_json,coalesce(tool_key,''),coalesce(approval_ref,''),coalesce(approval_consumption_ref,''),coalesce(input_digest,'')
		FROM iam.panel_entitlements WHERE tenant_id=$1 AND (resource_ref IS NULL OR resource_ref=nullif($2,'')::uuid) AND (project_ref IS NULL OR project_ref=nullif($3,'')) LIMIT 10001`, p.Tenant, target.Resource, target.Project)
		if err != nil {
			return nil, PolicyDown
		}
		list := []PanelEntitlement{}
		for rows.Next() {
			var v PanelEntitlement
			var actions string
			if err := rows.Scan(&v.Tenant, &v.ID, &v.Kind, &v.Subject, &v.Resource, &v.Environment, &v.Project, &v.Role, &v.RoleRevision, &actions, &v.Tool, &v.Approval, &v.Consumption, &v.InputDigest); err != nil || json.Unmarshal([]byte(actions), &v.Actions) != nil || !validPanelEntitlement(v) || total == 10000 {
				rows.Close()
				return nil, PolicyDown
			}
			list = append(list, v)
			total++
		}
		if rows.Err() != nil {
			rows.Close()
			return nil, PolicyDown
		}
		if rows.Close() != nil {
			return nil, PolicyDown
		}
		out[target] = list
	}
	if tx.Commit() != nil {
		return nil, PolicyDown
	}
	return out, nil
}
