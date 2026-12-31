-- Conditional authorization-domain migration, after authorization_service.sql.
-- Use only if the owning authorization service uses this schema. This view is
-- live evidence, not a permission decision, positive cache, or grant history.
CREATE VIEW iam.panel_entitlements WITH (security_barrier = true) AS
SELECT b.tenant_id, b.id AS evidence_id, 'ROLE'::text AS evidence_kind,
       b.subject_ref, b.resource_ref, b.environment_ref, b.project_ref,
       r.id::text AS role_ref, r.revision AS role_revision,
       to_jsonb(r.actions)::text AS actions_json,
       NULL::varchar AS tool_key, NULL::varchar AS approval_ref,
       NULL::varchar AS approval_consumption_ref, NULL::varchar AS input_digest
FROM iam.role_bindings b JOIN iam.roles r ON (b.tenant_id,b.role_id) = (r.tenant_id,r.id)
WHERE r.enabled AND b.revoked_at IS NULL AND b.created_at <= statement_timestamp()
  AND (b.expires_at IS NULL OR b.expires_at > statement_timestamp())
  AND b.tenant_id = nullif(current_setting('control_plane.tenant_id', true), '')
  AND nullif(current_setting('iam_panel.environment_ref', true), '') IS NOT NULL
  AND (b.environment_ref IS NULL OR b.environment_ref = current_setting('iam_panel.environment_ref', true))
  AND b.subject_ref IN (SELECT jsonb_array_elements_text(coalesce(nullif(current_setting('iam_panel.subjects', true), ''), '[]')::jsonb))
UNION ALL
SELECT g.tenant_id, g.id, 'GRANT'::text, g.subject_ref, g.resource_ref,
       g.environment_ref, g.project_ref, NULL::text, NULL::bigint,
       jsonb_build_array(g.action)::text, g.tool_key, g.approval_ref,
       g.approval_consumption_ref, g.input_digest
FROM iam.resource_grants g
WHERE g.revoked_at IS NULL AND g.created_at <= statement_timestamp() AND g.expires_at > statement_timestamp()
  AND g.tenant_id = nullif(current_setting('control_plane.tenant_id', true), '')
  AND g.environment_ref = nullif(current_setting('iam_panel.environment_ref', true), '')
  AND g.subject_ref IN (SELECT jsonb_array_elements_text(coalesce(nullif(current_setting('iam_panel.subjects', true), ''), '[]')::jsonb));
REVOKE ALL ON iam.panel_entitlements FROM PUBLIC;
