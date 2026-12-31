package resourcecatalog

import (
	"context"
	"errors"
	"slices"
)

// PanelSearch owns authorized search, conditional filtering and opaque cursors.
// It returns only resource IDs; its index cannot certify current object access
// or supply display data. It must not return counts or cursors over hidden rows.
type PanelSearch interface {
	SearchPanelIDs(context.Context, Principal, PanelQuery) ([]string, *string, error)
}

type PanelReadRef struct{ ID, Revision string }

type PanelCatalogRecord struct {
	Ref                                 PanelReadRef
	Tenant, Environment, Project        string
	Kind, Name, ReviewedSummary, Status string
	Management                          PanelManagement
}

// PanelCatalogRead reads canonical, versioned rows, not the legacy register
// response. Omitted IDs mean absence; databases or remote failures are errors.
type PanelCatalogRead interface {
	ReadPanelCatalog(context.Context, Principal, []string) (map[string]PanelCatalogRecord, error)
}

type PanelDecision struct {
	Ref           PanelReadRef
	ScopeRevision string
	Discover      bool
	Manage        bool
	Consume       string
	Actions       []string
	// ManagementFields grants the specific metadata fields allowed in this
	// projection. Management actions alone never disclose all metadata.
	ManagementFields []string
}

type PanelAccessDecisions interface {
	AuthorizePanelFilters(context.Context, Principal, PanelQuery) error
	DecidePanelAccess(context.Context, Principal, PanelScope, []PanelCatalogRecord) (map[string]PanelDecision, error)
}

type PanelReleaseFact struct {
	Ref           PanelReadRef
	ScopeRevision string
	Publication   PanelPublication
}

// A release lookup must resolve the current lane and version for each requested
// ref under the supplied principal. It returns a row even for verified absence
// of an active publication; it must not encode uncertainty as inactive.
type PanelReleaseRead interface {
	ReadPanelReleases(context.Context, Principal, PanelScope, []PanelReadRef) (map[string]PanelReleaseFact, error)
}

type panelAuthority struct {
	search  PanelSearch
	catalog PanelCatalogRead
	access  PanelAccessDecisions
	release PanelReleaseRead
}

func NewPanelAuthority(search PanelSearch, catalog PanelCatalogRead, access PanelAccessDecisions, release PanelReleaseRead) (PanelAuthority, error) {
	if search == nil || catalog == nil || access == nil || release == nil {
		return nil, errors.New("panel authority requires search, catalog, policy and release sources")
	}
	return &panelAuthority{search, catalog, access, release}, nil
}

func (a *panelAuthority) AuthorizePanelFilters(ctx context.Context, p Principal, q PanelQuery) error {
	return a.access.AuthorizePanelFilters(ctx, p, q)
}

func (a *panelAuthority) ListPanelResources(ctx context.Context, p Principal, q PanelQuery) ([]PanelFact, *string, error) {
	if q.Environment != p.Environment || (p.Project != "" && q.Project != p.Project) {
		return nil, nil, Forbidden
	}
	ids, cursor, err := a.search.SearchPanelIDs(ctx, p, q)
	if err != nil {
		return nil, nil, err
	}
	if ids == nil || q.Limit < 1 || q.Limit > 100 || len(ids) > q.Limit || !validPanelRefs(ids) ||
		(cursor != nil && (!validText(*cursor, 2048) || *cursor == q.Cursor)) {
		return nil, nil, DependencyDown
	}
	if len(ids) == 0 {
		return []PanelFact{}, cursor, nil
	}
	facts, err := a.hydrate(ctx, p, q.PanelScope, q.Project, ids, false)
	if err != nil {
		return nil, nil, err
	}
	return facts, cursor, nil
}

func (a *panelAuthority) GetPanelResource(ctx context.Context, p Principal, scope PanelScope, id string) (PanelFact, error) {
	if scope.Environment != p.Environment {
		return PanelFact{}, Forbidden
	}
	if !panelID(id) {
		return PanelFact{}, Invalid
	}
	facts, err := a.hydrate(ctx, p, scope, p.Project, []string{id}, true)
	if err != nil {
		return PanelFact{}, err
	}
	return facts[0], nil
}

func (a *panelAuthority) hydrate(ctx context.Context, p Principal, scope PanelScope,
	project string, ids []string, detail bool) ([]PanelFact, error) {
	rows, err := a.catalog.ReadPanelCatalog(ctx, p, slices.Clone(ids))
	if err != nil {
		return nil, err
	}
	if len(rows) != len(ids) {
		if detail && rows != nil && len(rows) == 0 {
			return nil, NotFound
		}
		return nil, DependencyDown
	}
	ordered := make([]PanelCatalogRecord, 0, len(ids))
	for _, id := range ids {
		row, ok := rows[id]
		if !ok || row.Ref.ID != id || !panelID(row.Ref.Revision) || row.Tenant != p.Tenant ||
			row.Environment != p.Environment || (project != "" && row.Project != project) ||
			(row.Management.Project != "" && row.Management.Project != row.Project) {
			return nil, DependencyDown
		}
		ordered = append(ordered, row)
	}
	return a.projectRows(ctx, p, scope, ordered, detail, false)
}

// Only a complete candidate scan may omit explicitly denied objects. A search
// index claiming to return authorized IDs must instead fail on a revoked row.
func (a *panelAuthority) projectRows(ctx context.Context, p Principal, scope PanelScope,
	ordered []PanelCatalogRecord, detail, scan bool) ([]PanelFact, error) {
	decisions, err := a.access.DecidePanelAccess(ctx, p, scope, slices.Clone(ordered))
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(ordered) {
		return nil, PolicyDown
	}
	facts := make([]PanelFact, 0, len(ordered))
	publicationRefs := make([]PanelReadRef, 0, len(ordered))
	refs := make(map[string]PanelReadRef, len(ordered))
	for _, row := range ordered {
		d, ok := decisions[row.Ref.ID]
		if !ok || d.Ref != row.Ref || d.ScopeRevision != p.ScopeRevision {
			return nil, PolicyDown
		}
		if !d.Discover {
			if detail {
				return nil, NotFound
			}
			if scan {
				continue
			}
			// A stale index cannot certify an empty/short page or a safe continuation.
			return nil, PolicyDown
		}
		if !oneOf(d.Consume, "ALLOWED", "REQUESTABLE", "DENIED") || d.Actions == nil || !validPanelRefs(d.Actions) {
			return nil, PolicyDown
		}
		m, err := permittedPanelManagement(row.Management, d)
		if err != nil {
			return nil, err
		}
		f := PanelFact{ID: row.Ref.ID, Kind: row.Kind, Name: row.Name, ReviewedSummary: row.ReviewedSummary,
			Status: row.Status, Discover: true, Consume: d.Consume, Actions: slices.Clone(d.Actions), Management: m}
		facts = append(facts, f)
		refs[f.ID] = row.Ref
		if d.Consume == "ALLOWED" || d.Manage {
			publicationRefs = append(publicationRefs, row.Ref)
		}
	}
	if len(publicationRefs) == 0 {
		return facts, nil
	}
	publications, err := a.release.ReadPanelReleases(ctx, p, scope, slices.Clone(publicationRefs))
	if err != nil {
		return nil, err
	}
	if len(publications) != len(publicationRefs) {
		return nil, DependencyDown
	}
	for i, f := range facts {
		if f.Consume != "ALLOWED" && f.Management == nil {
			continue
		}
		pub, ok := publications[f.ID]
		if !ok || pub.Ref != refs[f.ID] || pub.ScopeRevision != p.ScopeRevision ||
			pub.Publication.Environment != p.Environment ||
			(scope.Lane != "" && pub.Publication.Lane != "" && pub.Publication.Lane != scope.Lane) {
			return nil, DependencyDown
		}
		view := pub.Publication
		view.RuntimeRefs = slices.Clone(view.RuntimeRefs)
		facts[i].Publication = &view
	}
	return facts, nil
}

func permittedPanelManagement(m PanelManagement, d PanelDecision) (*PanelManagement, error) {
	mutable := slices.Contains(d.Actions, "resource.edit") || slices.Contains(d.Actions, "resource.transfer")
	if !d.Manage {
		if mutable || len(d.ManagementFields) != 0 {
			return nil, PolicyDown
		}
		return nil, nil
	}
	out := &PanelManagement{}
	if mutable {
		out.Revision = m.Revision
	}
	if !validPanelRefs(d.ManagementFields) {
		return nil, PolicyDown
	}
	for _, field := range d.ManagementFields {
		switch field {
		case "key":
			out.Key = m.Key
		case "owner_ref":
			out.Owner = m.Owner
		case "group_ref":
			out.Group = m.Group
		case "project_ref":
			out.Project = m.Project
		case "origin_ref":
			out.Origin = m.Origin
		case "risk_level":
			out.Risk = m.Risk
		default:
			return nil, PolicyDown
		}
	}
	return out, nil
}
