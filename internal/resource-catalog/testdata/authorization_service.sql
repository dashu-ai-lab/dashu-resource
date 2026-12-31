-- 权限服务独立数据库。只有企业现有权限服务不能满足资源/环境/项目/工具级授权时才部署本库；
-- 已有满足契约的权限服务则直接接入，不双写、不镜像、不平行创建角色权限。
-- psql -X -v ON_ERROR_STOP=1 -1 "$AUTHORIZATION_DATABASE_URL" -f schema/v4/authorization_service.sql
CREATE SCHEMA iam;
-- 角色动作是一起维护的一份短清单，按角色加载；不再单建 actions 和 role_permissions 表。
CREATE TABLE iam.roles (
 tenant_id varchar(160) NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), role_key varchar(100) NOT NULL,
 name varchar(256) NOT NULL, actions text[] NOT NULL CHECK(cardinality(actions)>0 AND array_position(actions,NULL) IS NULL),
 enabled boolean NOT NULL DEFAULT true, revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,role_key)
);
-- subject_ref 是权威身份源 issuer+subject 或 group ID，不保存人员、组织及组成员。组身份在线解析。
CREATE TABLE iam.role_bindings (
 tenant_id varchar(160) NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), role_id uuid NOT NULL,
 subject_ref varchar(512) NOT NULL, resource_ref uuid, environment_ref varchar(256), project_ref varchar(256),
 created_by varchar(512) NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz, revoked_at timestamptz,
 PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,role_id) REFERENCES iam.roles(tenant_id,id),
 CHECK(expires_at IS NULL OR expires_at>created_at), CHECK(revoked_at IS NULL OR revoked_at>=created_at)
);
CREATE INDEX role_subject ON iam.role_bindings(tenant_id,subject_ref) WHERE revoked_at IS NULL;
-- 角色管理权限与资源使用权限分开；每次使用在线检查角色、具体资源授权、源系统权限和委托范围。
CREATE TABLE iam.resource_grants (
 tenant_id varchar(160) NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(),
 subject_ref varchar(512) NOT NULL, resource_ref uuid NOT NULL, environment_ref varchar(256) NOT NULL, project_ref varchar(256),
 action varchar(80) NOT NULL, tool_key varchar(256),
 approval_ref varchar(256) NOT NULL, approval_consumption_ref varchar(256) NOT NULL, input_digest varchar(64) NOT NULL CHECK(input_digest ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, revoked_at timestamptz,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,approval_ref), CHECK(expires_at>created_at), CHECK(revoked_at IS NULL OR revoked_at>=created_at)
);
CREATE INDEX resource_grant_lookup ON iam.resource_grants(tenant_id,subject_ref,resource_ref,environment_ref,action) WHERE revoked_at IS NULL;
-- 本服务自身权限变更审计，仅保留发生过的事实，不在控制面重复落库。
CREATE TABLE iam.change_log (
 tenant_id varchar(160) NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), actor_ref varchar(512) NOT NULL,
 action varchar(80) NOT NULL, object_ref text NOT NULL, trace_id varchar(128) NOT NULL, details jsonb NOT NULL CHECK(jsonb_typeof(details)='object'),
 occurred_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id)
);
CREATE INDEX iam_trace ON iam.change_log(tenant_id,trace_id);
CREATE FUNCTION iam.guard_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR (to_jsonb(OLD)-'revoked_at') IS DISTINCT FROM (to_jsonb(NEW)-'revoked_at') THEN RAISE EXCEPTION 'grant may only be revoked once' USING ERRCODE='23514'; END IF; RETURN NEW;
END $$;
CREATE TRIGGER grant_revoke BEFORE UPDATE OR DELETE ON iam.resource_grants FOR EACH ROW EXECUTE FUNCTION iam.guard_grant();
CREATE TRIGGER role_binding_revoke BEFORE UPDATE OR DELETE ON iam.role_bindings FOR EACH ROW EXECUTE FUNCTION iam.guard_grant();
CREATE FUNCTION iam.reject_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'immutable change log' USING ERRCODE='23514'; END $$;
CREATE TRIGGER immutable_log BEFORE UPDATE OR DELETE ON iam.change_log FOR EACH ROW EXECUTE FUNCTION iam.reject_change();
-- 授权服务 API: Check(actor,subject,resource,environment,project,action,tool); Grant(approval_ref,input_digest);
-- Revoke(grant_id); List(scope); 每次写先验证可信身份/所属组/批准输入；变更+change_log 同事务。
-- 服务身份代用户调用需要可信短时委托 + subject 当前有效授权，不能仅凭 actor 有权限。
-- 本基线不缓存正向授权，不建 policy_epoch、组织镜像、长期委托和判权结果历史表。拒绝/允许的必要调用证据由入口审计。
DO $$ DECLARE r record; BEGIN
 FOR r IN SELECT tablename FROM pg_tables WHERE schemaname='iam' LOOP
  EXECUTE format('ALTER TABLE iam.%I ENABLE ROW LEVEL SECURITY',r.tablename); EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',r.tablename);
  EXECUTE format('CREATE POLICY tenant_isolation ON iam.%I USING (tenant_id=nullif(current_setting(''control_plane.tenant_id'',true),'''')) WITH CHECK (tenant_id=nullif(current_setting(''control_plane.tenant_id'',true),''''))',r.tablename);
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA iam FROM PUBLIC;
