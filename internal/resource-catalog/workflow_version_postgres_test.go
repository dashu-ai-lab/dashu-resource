package resourcecatalog

import (
	"strings"
	"testing"
)

func TestPostgresWorkflowVersions(t *testing.T) {
	ctx, owner, reader := panelDatabaseFixture(t, "resource_service.sql", "resource_workflow_version_read.sql", "grant_workflow_version_read.sql")
	reader.SetMaxOpenConns(1)
	if _, err := NewPostgresWorkflowVersions(ctx, owner); err == nil {
		t.Fatal("目录所有者不应作为读取角色")
	}
	source, err := NewPostgresWorkflowVersions(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	const resource = "10000000-0000-4000-8000-000000000001"
	const version = "10000000-0000-4000-8000-000000000002"
	const draft = "10000000-0000-4000-8000-000000000003"
	const other = "10000000-0000-4000-8000-000000000004"
	const otherVersion = "10000000-0000-4000-8000-000000000005"
	artifact := strings.Repeat("a", 64)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := owner.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO cp_catalog.resources(tenant_id,id,kind,resource_key,name,owner_ref,group_ref,project_ref)
	 VALUES('tenant',$1,'SKILL','key','skill','owner','group',NULL),
	 ('tenant',$2,'SKILL','other','other','owner','group','project')`, resource, other)
	const insert = `INSERT INTO cp_catalog.versions(tenant_id,id,resource_id,version_no,description,manifest,created_by)
	 VALUES('tenant',$1,$2,$3,'fixture', jsonb_build_object('artifact_ref','artifact:fixture',
	 'artifact_digest',$4::text,'verification_ref','fixture','runtime_targets',jsonb_build_array('HARNESS')), 'owner')`
	exec(insert, version, resource, 1, artifact)
	exec(insert, draft, resource, 2, artifact)
	exec(insert, otherVersion, other, 1, artifact)
	exec(`UPDATE cp_catalog.versions SET state='SEALED',digest=$1,sealed_at=clock_timestamp() WHERE id IN ($2,$3)`,
		strings.Repeat("b", 64), version, otherVersion)
	for _, tc := range []struct {
		name, tenant, resource, version, artifact string
		want                                      bool
	}{
		{"确切封存版本", "tenant", resource, version, "sha256:" + artifact, true},
		{"接口由独立策略核验", "tenant", resource, version, "", true},
		{"封存总摘要不能充当制品摘要", "tenant", resource, version, "sha256:" + strings.Repeat("b", 64), false},
		{"草稿不能使用", "tenant", resource, draft, "", false},
		{"另一资源版本", "tenant", resource, otherVersion, "", false},
		{"项目资源不能回退个人范围", "tenant", other, otherVersion, "", false},
		{"不同租户", "other", resource, version, "", false},
		{"非本地版本", "tenant", resource, "latest", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := source.CheckWorkflowVersion(ctx, tc.tenant, tc.resource, tc.version, tc.artifact)
			if err != nil || got != tc.want {
				t.Fatalf("got=%t err=%v", got, err)
			}
		})
	}
	var count int
	if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM cp_catalog.workflow_version_read`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("租户上下文泄漏: %d %v", count, err)
	}
	if _, err := reader.ExecContext(ctx, `SELECT manifest FROM cp_catalog.versions`); err == nil {
		t.Fatal("读取角色能访问原始清单")
	}
	exec(`UPDATE cp_catalog.resources SET status='RETIRED' WHERE tenant_id='tenant' AND id=$1`, resource)
	if ok, err := source.CheckWorkflowVersion(ctx, "tenant", resource, version, ""); err != nil || ok {
		t.Fatalf("退役仍可用: %t %v", ok, err)
	}
	var role string
	if err := reader.QueryRowContext(ctx, `SELECT current_user`).Scan(&role); err != nil {
		t.Fatal(err)
	}
	// 测试角色由隔离 fixture 生成，仅在这个资源域测试库授予额外列级权限。
	var quoted string
	if err := owner.QueryRowContext(ctx, `SELECT quote_ident($1::text)`, role).Scan(&quoted); err != nil {
		t.Fatal(err)
	}
	exec(`GRANT SELECT (manifest) ON cp_catalog.versions TO ` + quoted)
	if _, err := NewPostgresWorkflowVersions(ctx, reader); err == nil {
		t.Fatal("额外列读权限未被门禁拦截")
	}
	exec(`REVOKE SELECT (manifest) ON cp_catalog.versions FROM ` + quoted)
	exec(`REVOKE SELECT ON cp_catalog.workflow_version_read FROM ` + quoted)
	if ok, err := source.CheckWorkflowVersion(ctx, "tenant", resource, version, ""); err == nil || ok {
		t.Fatal("权威故障没有失败关闭")
	}
}
