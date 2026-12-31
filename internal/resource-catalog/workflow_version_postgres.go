package resourcecatalog

import (
	"context"
	"database/sql"
	"regexp"
)

// PostgresWorkflowVersions 只读取既有 V4 资源域的专用投影。该事实不表示当前员工有执行权，
// 也不表示特定环境已发布或允许调试；这些条件仍由权限、发布和执行策略所有者判断。
type PostgresWorkflowVersions struct{ db *sql.DB }

var workflowResourceDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// NewPostgresWorkflowVersions 确保使用主库和专用最小权限读取身份，不允许共享发布或目录管理角色。
func NewPostgresWorkflowVersions(ctx context.Context, db *sql.DB) (*PostgresWorkflowVersions, error) {
	if db == nil {
		return nil, DependencyDown
	}
	const readySQL = `SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT pg_is_in_recovery()
	 AND has_schema_privilege(current_user,n.oid,'USAGE')
	 AND NOT has_schema_privilege(current_user,n.oid,'CREATE')
	 AND NOT pg_has_role(current_user,n.nspowner,'MEMBER')
	 AND v.relkind='v' AND has_table_privilege(current_user,v.oid,'SELECT')
	 AND NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace=n.oid AND c.relkind IN ('r','p','v','m','f')
	 AND (pg_has_role(current_user,c.relowner,'MEMBER')
	 OR (c.oid<>v.oid AND has_any_column_privilege(current_user,c.oid,'SELECT'))
	 OR has_any_column_privilege(current_user,c.oid,'INSERT, UPDATE, REFERENCES')
	 OR has_table_privilege(current_user,c.oid,'DELETE, TRUNCATE, TRIGGER')))
	 FROM pg_roles r JOIN pg_namespace n ON n.nspname='cp_catalog'
	 JOIN pg_class v ON v.oid=to_regclass('cp_catalog.workflow_version_read')
	 WHERE r.rolname=current_user`
	var ready bool
	if err := db.QueryRowContext(ctx, readySQL).Scan(&ready); err != nil || !ready {
		return nil, DependencyDown
	}
	return &PostgresWorkflowVersions{db: db}, nil
}

// CheckWorkflowVersion 对应 DEBUG 的个人范围。只检查指定资源的指定封存版本仍有效；
// 若请求包含制品摘要，则必须是目录当前明确支持的包类制品且与其封存摘要一致。
// 接口摘要和具体动作须由源系统在线核验，不从目录总摘要推导。缺行、退役或错版本统一不可用。
func (s *PostgresWorkflowVersions) CheckWorkflowVersion(ctx context.Context, tenant, resource, version, artifact string) (bool, error) {
	if s == nil || s.db == nil || ctx.Err() != nil || !validText(tenant, 160) {
		return false, DependencyDown
	}
	if !panelUUID.MatchString(resource) || !panelUUID.MatchString(version) ||
		(artifact != "" && !workflowResourceDigest.MatchString(artifact)) {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, DependencyDown
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT set_config('control_plane.tenant_id',$1,true)`, tenant); err != nil {
		return false, DependencyDown
	}
	// 主库状态和确切版本事实在同一个语句内读取；切换到副本不是资源拒绝。
	const query = `SELECT NOT pg_is_in_recovery(), EXISTS (
	 SELECT 1 FROM cp_catalog.workflow_version_read
	 WHERE tenant_id=$1 AND resource_id=$2::uuid AND version_id=$3::uuid
	 AND sealed_digest ~ '^[0-9a-f]{64}$'
	 AND ($4='' OR ('sha256:'||artifact_digest)=$4))`
	var primary, available bool
	if err = tx.QueryRowContext(ctx, query, tenant, resource, version, artifact).Scan(&primary, &available); err != nil || !primary {
		return false, DependencyDown
	}
	if err = tx.Commit(); err != nil || ctx.Err() != nil {
		return false, DependencyDown
	}
	return available, nil
}
