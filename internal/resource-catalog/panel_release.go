package resourcecatalog

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// PanelBindingEvidence represents the release domain's durable pointer, not the
// permission to use it or evidence that the external runtime is currently ready.
type PanelBindingEvidence struct {
	Tenant, Resource, Environment, Lane, BindingID string
	Generation                                     int64
	OperationID, VersionID, VersionDigest          string
	Serving, Confirmed, Changing                   bool
}

// Each requested resource has an explicit non-nil slice: zero means confirmed
// absence; two means ambiguous lane selection (no need to enumerate more).
type PanelBindingRead interface {
	ReadPanelBindings(context.Context, Principal, PanelScope, []PanelReadRef) (map[string][]PanelBindingEvidence, error)
}

// The authoritative evaluator checks the current scope/lane, catalog revision,
// version/digest, current runtime readiness/compatibility and visibility of the
// version and each runtime reference. It must revalidate the pointer/generation
// against the owning authorities (including changes since the evidence read),
// and must not infer any of these decisions from the database pointer alone.
type PanelPublicationDecision struct {
	Ref            PanelReadRef
	ScopeRevision  string
	Binding        PanelBindingEvidence
	State          string // READY or BLOCKED, not an unspecified boolean default
	Compatibility  string
	VersionVisible bool
	RuntimeRefs    []string
}

type PanelPublicationPolicy interface {
	EvaluatePanelPublication(context.Context, Principal, PanelScope, PanelReadRef, PanelBindingEvidence) (PanelPublicationDecision, error)
}

// NewPostgresScannedPanelAuthority composes the three domain readers without
// treating stored evidence as an authorization or runtime-readiness decision.
// The host owns the pools and must supply their dedicated read-only roles.
func NewPostgresScannedPanelAuthority(catalogDB, authorizationDB, releaseDB *sql.DB,
	members PanelMembershipSource, accessPolicy PanelEntitlementPolicy, publicationPolicy PanelPublicationPolicy,
	cursorKey []byte, now func() time.Time) (PanelAuthority, error) {
	if catalogDB == nil || authorizationDB == nil || releaseDB == nil ||
		catalogDB == authorizationDB || catalogDB == releaseDB || authorizationDB == releaseDB {
		return nil, errors.New("resource panel requires separate catalog, authorization and release reader pools")
	}
	catalog, err := NewPostgresPanelCatalog(catalogDB)
	if err != nil {
		return nil, err
	}
	entitlements, err := NewPostgresPanelEntitlements(authorizationDB)
	if err != nil {
		return nil, err
	}
	access, err := NewLivePanelAccess(members, entitlements, accessPolicy)
	if err != nil {
		return nil, err
	}
	bindings, err := NewPostgresPanelBindings(releaseDB)
	if err != nil {
		return nil, err
	}
	release, err := NewLivePanelRelease(bindings, publicationPolicy)
	if err != nil {
		return nil, err
	}
	return NewScannedPanelAuthority(catalog, access, release, cursorKey, now)
}

type livePanelRelease struct {
	read   PanelBindingRead
	policy PanelPublicationPolicy
}

func NewLivePanelRelease(read PanelBindingRead, policy PanelPublicationPolicy) (PanelReleaseRead, error) {
	if read == nil || policy == nil {
		return nil, errors.New("panel release requires durable binding source and live publication policy")
	}
	return &livePanelRelease{read, policy}, nil
}

func panelReleaseRefs(p Principal, scope PanelScope, refs []PanelReadRef) bool {
	if !validEntitlementPrincipal(p) || scope.Environment != p.Environment || (scope.Lane != "" && !panelID(scope.Lane)) || len(refs) > 100 {
		return false
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		if !panelID(ref.ID) || !panelID(ref.Revision) || seen[ref.ID] {
			return false
		}
		seen[ref.ID] = true
	}
	return true
}

func validPanelBinding(p Principal, scope PanelScope, ref PanelReadRef, b PanelBindingEvidence) bool {
	if b.Tenant != p.Tenant || b.Resource != ref.ID || b.Environment != scope.Environment || !panelID(b.Lane) || (scope.Lane != "" && b.Lane != scope.Lane) || !panelUUID.MatchString(b.BindingID) || !b.Confirmed || b.Generation < 0 {
		return false
	}
	if b.Generation == 0 {
		return !b.Serving && b.OperationID == "" && b.VersionID == "" && b.VersionDigest == ""
	}
	return panelUUID.MatchString(b.OperationID) && panelUUID.MatchString(b.VersionID) && entitlementDigest.MatchString(b.VersionDigest)
}

func (s *livePanelRelease) ReadPanelReleases(ctx context.Context, p Principal, scope PanelScope, refs []PanelReadRef) (map[string]PanelReleaseFact, error) {
	if !panelReleaseRefs(p, scope, refs) {
		return nil, DependencyDown
	}
	evidence, err := s.read.ReadPanelBindings(ctx, p, scope, slices.Clone(refs))
	if err != nil {
		return nil, err
	}
	if len(evidence) != len(refs) {
		return nil, DependencyDown
	}
	out := make(map[string]PanelReleaseFact, len(refs))
	for _, ref := range refs {
		candidates, ok := evidence[ref.ID]
		if !ok || candidates == nil || len(candidates) > 2 || (scope.Lane != "" && len(candidates) > 1) {
			return nil, DependencyDown
		}
		pub := PanelPublication{Environment: scope.Environment, Compatibility: "UNKNOWN", RuntimeRefs: []string{}, Blocked: true}
		lanes := map[string]bool{}
		ids := map[string]bool{}
		for _, b := range candidates {
			if !validPanelBinding(p, scope, ref, b) || lanes[b.Lane] || ids[b.BindingID] {
				return nil, DependencyDown
			}
			lanes[b.Lane] = true
			ids[b.BindingID] = true
		}
		if len(candidates) == 1 {
			b := candidates[0]
			pub.Lane = b.Lane
			// A disabled/unpublished binding or an in-flight external change is known
			// blocked. Do not use the last pointer to advertise healthy execution.
			if b.Serving && !b.Changing {
				d, err := s.policy.EvaluatePanelPublication(ctx, p, scope, ref, b)
				if err != nil {
					return nil, err
				}
				if d.Ref != ref || d.ScopeRevision != p.ScopeRevision || d.Binding != b || !oneOf(d.State, "READY", "BLOCKED") || !panelCompatibility(d.Compatibility) || d.RuntimeRefs == nil || !validPanelRefs(d.RuntimeRefs) {
					return nil, DependencyDown
				}
				pub.Live = true
				pub.Blocked = d.State != "READY"
				pub.Compatibility = d.Compatibility
				if d.VersionVisible {
					pub.Version = b.VersionID
				}
				pub.RuntimeRefs = slices.Clone(d.RuntimeRefs)
			}
		}
		out[ref.ID] = PanelReleaseFact{Ref: ref, ScopeRevision: p.ScopeRevision, Publication: pub}
	}
	return out, nil
}

// PostgresPanelBindings is a release-domain read adapter. It uses only the
// narrow view on a dedicated pool, not the control plane or other domain DBs.
type PostgresPanelBindings struct{ db *sql.DB }

func NewPostgresPanelBindings(db *sql.DB) (*PostgresPanelBindings, error) {
	if db == nil {
		return nil, errors.New("release reader database required")
	}
	return &PostgresPanelBindings{db}, nil
}

func (s *PostgresPanelBindings) ReadPanelBindings(ctx context.Context, p Principal, scope PanelScope, refs []PanelReadRef) (map[string][]PanelBindingEvidence, error) {
	if !panelReleaseRefs(p, scope, refs) {
		return nil, DependencyDown
	}
	return s.readBindings(ctx, p, scope, refs, false)
}

// ExecutionBindingFence 是执行权威声称已授权的资源及其发布指针，不含消费权限。
// 版本摘要使用任务协议的 sha256: 前缀，转换仅在发布读侧发生。
type ExecutionBindingFence struct {
	Resource, Version, Digest, Binding string
	Generation                         int64
}

// CheckExecutionBindings 在主库同一只读快照中核对精确发布指针。
// 不查询面板展示投影，也不把 serving 当成当前员工的模型或工具授权。
func (s *PostgresPanelBindings) CheckExecutionBindings(ctx context.Context, tenant, env, lane string,
	fences []ExecutionBindingFence) error {
	if !panelID(tenant) || !panelID(env) || !panelID(lane) || len(fences) == 0 || len(fences) > 201 {
		return DependencyDown
	}
	refs := make([]PanelReadRef, 0, len(fences))
	seen := make(map[string]bool, len(fences))
	for _, f := range fences {
		if seen[f.Resource] || !panelUUID.MatchString(f.Version) || !panelUUID.MatchString(f.Binding) ||
			!digestPattern.MatchString(f.Digest) || f.Generation < 1 || f.Generation > 9007199254740991 {
			return DependencyDown
		}
		seen[f.Resource] = true
		refs = append(refs, PanelReadRef{ID: f.Resource})
	}
	p := Principal{Tenant: tenant, Environment: env}
	rows, err := s.readBindings(ctx, p, PanelScope{Environment: env, Lane: lane}, refs, true)
	if err != nil || ctx.Err() != nil {
		return DependencyDown
	}
	for _, f := range fences {
		matches := rows[f.Resource]
		if len(matches) != 1 || !matchesFence(matches[0], f) {
			return Conflict
		}
	}
	return nil
}

// 已确认不存在、不再服务或正在变更均不能沿用旧配置；跨版本与旧代际也不能互换。
func matchesFence(b PanelBindingEvidence, f ExecutionBindingFence) bool {
	return b.Serving && !b.Changing && b.BindingID == f.Binding && b.Generation == f.Generation &&
		b.VersionID == f.Version && "sha256:"+b.VersionDigest == f.Digest
}

// 发布域持久指针支持两个调用方：面板允许未选通道，执行检查则只接受指定通道与主库。
func (s *PostgresPanelBindings) readBindings(ctx context.Context, p Principal, scope PanelScope,
	refs []PanelReadRef, requirePrimary bool) (map[string][]PanelBindingEvidence, error) {
	// 此表只接受资源注册域的 UUID，不能把其他命名空间解释成确定不存在。
	for _, ref := range refs {
		if !panelUUID.MatchString(ref.ID) {
			return nil, DependencyDown
		}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, DependencyDown
	}
	defer tx.Rollback()
	if requirePrimary {
		var primary bool
		if tx.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery()`).Scan(&primary) != nil || !primary {
			return nil, DependencyDown
		}
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('control_plane.tenant_id',$1,true),set_config('release_panel.environment_ref',$2,true),set_config('release_panel.lane_key',$3,true)`, p.Tenant, p.Environment, scope.Lane); err != nil {
		return nil, DependencyDown
	}
	out := make(map[string][]PanelBindingEvidence, len(refs))
	for _, ref := range refs {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('release_panel.resource_ref',$1,true)`, ref.ID); err != nil {
			return nil, DependencyDown
		}
		rows, err := tx.QueryContext(ctx, `SELECT tenant_id,resource_id::text,environment_ref,lane_key,binding_id::text,generation,coalesce(active_operation_id::text,''),coalesce(version_id::text,''),coalesce(version_digest,''),serving,pointer_confirmed,changing
   FROM cp_delivery.panel_binding_read WHERE tenant_id=$1 AND environment_ref=$2 AND resource_id=$3::uuid AND ($4='' OR lane_key=$4) ORDER BY lane_key LIMIT 2`, p.Tenant, scope.Environment, ref.ID, scope.Lane)
		if err != nil {
			return nil, DependencyDown
		}
		list := []PanelBindingEvidence{}
		for rows.Next() {
			var b PanelBindingEvidence
			if err := rows.Scan(&b.Tenant, &b.Resource, &b.Environment, &b.Lane, &b.BindingID, &b.Generation, &b.OperationID, &b.VersionID, &b.VersionDigest, &b.Serving, &b.Confirmed, &b.Changing); err != nil || !validPanelBinding(p, scope, ref, b) {
				rows.Close()
				return nil, DependencyDown
			}
			list = append(list, b)
		}
		if rows.Err() != nil {
			rows.Close()
			return nil, DependencyDown
		}
		if rows.Close() != nil {
			return nil, DependencyDown
		}
		out[ref.ID] = list
	}
	if tx.Commit() != nil {
		return nil, DependencyDown
	}
	return out, nil
}
