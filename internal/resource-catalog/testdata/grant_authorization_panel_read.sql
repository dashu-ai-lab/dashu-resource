-- Run in the authorization database as migration owner. Supply a dedicated
-- reader role without owner/BYPASSRLS/base table access.
GRANT USAGE ON SCHEMA iam TO :"panel_reader_role";
GRANT SELECT ON iam.panel_entitlements TO :"panel_reader_role";
