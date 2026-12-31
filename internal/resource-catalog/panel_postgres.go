package resourcecatalog

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
)

// PostgresPanelCatalog reads only the reviewed resource-domain view. The pool
// uses a dedicated non-owner, non-BYPASSRLS role with no base table grants.
// Candidate rows are internal evidence, not authorized employee search results.
type PostgresPanelCatalog struct{ db *sql.DB }

func NewPostgresPanelCatalog(db *sql.DB) (*PostgresPanelCatalog, error) {
	if db == nil {
		return nil, errors.New("resource panel catalog database is required")
	}
	return &PostgresPanelCatalog{db}, nil
}

var panelUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validCatalogScope(p Principal) bool {
	return panelID(p.Tenant) && panelID(p.Environment) && (p.Project == "" || panelID(p.Project))
}

func (s *PostgresPanelCatalog) ReadPanelCatalog(ctx context.Context, p Principal,
	ids []string) (map[string]PanelCatalogRecord, error) {
	if !validCatalogScope(p) {
		return nil, Unauthorized
	}
	if !validPanelRefs(ids) {
		return nil, Invalid
	}
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		// Non-local API IDs are absent; never cast arbitrary identifiers to UUID.
		if panelUUID.MatchString(id) {
			keys = append(keys, id)
		}
	}
	out := make(map[string]PanelCatalogRecord, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	rows, err := s.readPanelRows(ctx, p, `AND resource_id = ANY(
		ARRAY(SELECT k::uuid FROM unnest($3::text[]) AS k))`, keys)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.Ref.ID] = row
	}
	return out, nil
}

// ReadPanelCandidates enumerates one bounded catalog snapshot. No search text,
// management metadata filter or pagination offset is applied before authorization.
func (s *PostgresPanelCatalog) ReadPanelCandidates(ctx context.Context, p Principal,
	project string) ([]PanelCatalogRecord, error) {
	if !validCatalogScope(p) || (project != "" && !panelID(project)) {
		return nil, Unauthorized
	}
	if p.Project != "" && p.Project != project {
		return nil, Forbidden
	}
	// Use the requested narrower project for the database view, without changing
	// the original principal used by the downstream authorization policy.
	p.Project = project
	return s.readPanelRows(ctx, p, `ORDER BY resource_id LIMIT $3`, maxPanelCandidates+1)
}

func (s *PostgresPanelCatalog) readPanelRows(ctx context.Context, p Principal,
	suffix string, arg any) ([]PanelCatalogRecord, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, DependencyDown
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('control_plane.tenant_id', $1, true),
		set_config('resource_panel.environment_ref', $2, true), set_config('resource_panel.project_ref', $3, true)`,
		p.Tenant, p.Environment, p.Project); err != nil {
		return nil, DependencyDown
	}
	// The suffix is internal constant SQL, never derived from request parameters.
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, environment_ref, resource_id::text, panel_record_revision,
		review_current, kind, name, status, resource_key, owner_ref, group_ref, coalesce(project_ref, ''),
		risk_level, coalesce(origin_ref, ''), coalesce(governance_revision, ''), reviewed_summary
		FROM cp_catalog.panel_catalog_read WHERE tenant_id = $1 AND environment_ref = $2 `+suffix,
		p.Tenant, p.Environment, arg)
	if err != nil {
		return nil, DependencyDown
	}
	defer rows.Close()
	out := []PanelCatalogRecord{}
	for rows.Next() {
		v, err := scanPanelCatalog(rows, p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if rows.Err() != nil || tx.Commit() != nil {
		return nil, DependencyDown
	}
	return out, nil
}

func scanPanelCatalog(rows *sql.Rows, p Principal) (PanelCatalogRecord, error) {
	var v PanelCatalogRecord
	var revision int64
	var current bool
	if err := rows.Scan(&v.Tenant, &v.Environment, &v.Ref.ID, &revision, &current, &v.Kind, &v.Name,
		&v.Status, &v.Management.Key, &v.Management.Owner, &v.Management.Group, &v.Project,
		&v.Management.Risk, &v.Management.Origin, &v.Management.Revision, &v.ReviewedSummary); err != nil {
		return v, DependencyDown
	}
	if !current || revision < 1 || v.Tenant != p.Tenant || v.Environment != p.Environment ||
		(p.Project != "" && v.Project != p.Project) {
		return v, DependencyDown
	}
	v.Ref.Revision = strconv.FormatInt(revision, 10)
	v.Management.Project = v.Project
	if v.Kind == "KNOWLEDGE" {
		v.Kind = "KNOWLEDGE_BASE"
	}
	switch v.Status {
	case "ACTIVE":
		v.Status = "REGISTERED"
	case "RETIRED":
		v.Status = "ARCHIVED"
	default:
		return v, DependencyDown
	}
	if v.Management.Risk == "NORMAL" {
		v.Management.Risk = "MEDIUM"
	}
	if !panelKind(v.Kind) || !validText(v.Name, 256) || !validText(v.ReviewedSummary, 4096) ||
		!oneOf(v.Management.Risk, "LOW", "MEDIUM", "HIGH") {
		return v, DependencyDown
	}
	return v, nil
}
