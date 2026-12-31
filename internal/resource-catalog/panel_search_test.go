package resourcecatalog

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"
)

type scanFixture struct {
	*panelSourcesFixture
	calls int
}

func (f *scanFixture) ReadPanelCandidates(context.Context, Principal, string) ([]PanelCatalogRecord, error) {
	f.calls++
	rows := []PanelCatalogRecord{}
	for _, row := range f.rows {
		rows = append(rows, row)
	}
	return rows, nil
}

func addScanRow(f *panelSourcesFixture, id string, discover bool) {
	row, d := f.rows["r1"], f.decisions["r1"]
	row.Ref.ID, d.Ref.ID = id, id
	d.Discover = discover
	f.rows[id], f.decisions[id] = row, d
}

func scanTestAuthority(t *testing.T) (*scanFixture, PanelAuthority, *time.Time) {
	t.Helper()
	f := &scanFixture{panelSourcesFixture: panelTestSources()}
	addScanRow(f.panelSourcesFixture, "r2", false)
	addScanRow(f.panelSourcesFixture, "r3", true)
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	a, err := NewScannedPanelAuthority(f, f, f, bytes.Repeat([]byte{7}, 32), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return f, a, &now
}

func TestPanelScanCursor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*scanFixture, *Principal, *PanelQuery, *time.Time)
		want   error
	}{
		{"unchanged", func(*scanFixture, *Principal, *PanelQuery, *time.Time) {}, nil},
		{"hidden mutation", func(f *scanFixture, _ *Principal, _ *PanelQuery, _ *time.Time) {
			r := f.rows["r2"]
			r.Name = "private change"
			f.rows["r2"] = r
		}, nil},
		{"revoked first page", func(f *scanFixture, _ *Principal, _ *PanelQuery, _ *time.Time) {
			d := f.decisions["r1"]
			d.Discover = false
			f.decisions["r1"] = d
		}, Invalid},
		{"revoked next page", func(f *scanFixture, _ *Principal, _ *PanelQuery, _ *time.Time) {
			d := f.decisions["r3"]
			d.Discover = false
			f.decisions["r3"] = d
		}, Invalid},
		{"visible mutation", func(f *scanFixture, _ *Principal, _ *PanelQuery, _ *time.Time) {
			r := f.rows["r3"]
			r.ReviewedSummary = "changed summary"
			f.rows["r3"] = r
		}, Invalid},
		{"employee", func(_ *scanFixture, p *Principal, _ *PanelQuery, _ *time.Time) { p.Subject = "other" }, Invalid},
		{"client", func(_ *scanFixture, p *Principal, _ *PanelQuery, _ *time.Time) { p.Client = "other" }, Invalid},
		{"scope", func(_ *scanFixture, p *Principal, _ *PanelQuery, _ *time.Time) { p.ScopeRevision = "new" }, Invalid},
		{"query", func(_ *scanFixture, _ *Principal, q *PanelQuery, _ *time.Time) { q.Search = "new" }, Invalid},
		{"limit", func(_ *scanFixture, _ *Principal, q *PanelQuery, _ *time.Time) { q.Limit = 2 }, Invalid},
		{"lane", func(_ *scanFixture, _ *Principal, q *PanelQuery, _ *time.Time) { q.Lane = "other" }, Invalid},
		{"tamper", func(_ *scanFixture, _ *Principal, q *PanelQuery, _ *time.Time) { q.Cursor += "A" }, Invalid},
		{"expiry", func(_ *scanFixture, _ *Principal, _ *PanelQuery, now *time.Time) {
			*now = now.Add(panelCursorTTL)
		}, Invalid},
		{"policy missing", func(f *scanFixture, _ *Principal, _ *PanelQuery, _ *time.Time) {
			delete(f.decisions, "r2")
		}, PolicyDown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, a, now := scanTestAuthority(t)
			p, q := panelActor, PanelQuery{PanelScope: PanelScope{Environment: panelActor.Environment}, Limit: 1}
			facts, next, err := a.ListPanelResources(context.Background(), p, q)
			if err != nil || next == nil || len(facts) != 1 || facts[0].ID != "r1" {
				t.Fatal(facts, next, err)
			}
			q.Cursor = *next
			tc.change(f, &p, &q, now)
			facts, next, err = a.ListPanelResources(context.Background(), p, q)
			if err != tc.want || next != nil {
				t.Fatal(facts, next, err)
			}
			if err == nil && (len(facts) != 1 || facts[0].ID != "r3") || err != nil && facts != nil {
				t.Fatal(facts, err)
			}
		})
	}
}

func TestPanelScanFilters(t *testing.T) {
	for _, tc := range []struct {
		name         string
		query        PanelQuery
		allowFilters bool
		want         int
		failure      error
	}{
		{"reviewed summary", PanelQuery{Search: "REVIEWED"}, false, 2, nil},
		{"private key", PanelQuery{Search: "private-key-ref"}, false, 0, nil},
		{"hidden name", PanelQuery{Search: "hidden name"}, false, 0, nil},
		{"denied filter", PanelQuery{Owner: "unknown"}, false, 0, Forbidden},
		{"hidden owner", PanelQuery{Owner: "owner-1"}, true, 0, nil},
		{"hidden status", PanelQuery{Status: "REGISTERED"}, true, 0, nil},
		{"availability", PanelQuery{AccessState: "AVAILABLE"}, false, 0, nil},
		{"requestable", PanelQuery{AccessState: "REQUESTABLE"}, false, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, a, _ := scanTestAuthority(t)
			hidden := f.rows["r2"]
			hidden.Name = "hidden name"
			f.rows["r2"] = hidden
			if tc.allowFilters {
				f.filterErr = nil
			}
			q := tc.query
			q.Environment, q.Limit = panelActor.Environment, 10
			facts, next, err := a.ListPanelResources(context.Background(), panelActor, q)
			if err != tc.failure || len(facts) != tc.want || next != nil {
				t.Fatal(facts, next, err)
			}
			if tc.failure == Forbidden && f.calls != 0 {
				t.Fatal("unauthorized filter reached catalog")
			}
		})
	}
}

func TestPanelScanAuthorizedRelease(t *testing.T) {
	f, a, _ := scanTestAuthority(t)
	f.filterErr = nil
	d := f.decisions["r3"]
	d.Consume, d.Manage = "ALLOWED", true
	d.Actions = []string{"resource.edit"}
	d.ManagementFields = []string{"owner_ref"}
	f.decisions["r3"] = d
	f.releases = map[string]PanelReleaseFact{"r3": {Ref: d.Ref, ScopeRevision: panelActor.ScopeRevision,
		Publication: PanelPublication{Environment: panelActor.Environment, Lane: "lane-1", Version: "v1",
			RuntimeRefs: []string{"runtime-1"}, Live: true, Compatibility: "COMPATIBLE"}}}
	v := true
	q := PanelQuery{PanelScope: PanelScope{Environment: panelActor.Environment, Lane: "lane-1"}, Limit: 1,
		Available: &v, Owner: "owner-1", Runtime: "runtime-1"}
	facts, next, err := a.ListPanelResources(context.Background(), panelActor, q)
	if err != nil || next != nil || len(facts) != 1 || facts[0].ID != "r3" || len(f.releaseRefs) != 1 ||
		f.releaseRefs[0] != d.Ref {
		t.Fatal(facts, next, err, f.releaseRefs)
	}
	// Losing runtime-ref visibility must also remove the match; raw publication
	// identifiers are never a secondary search surface.
	pub := f.releases["r3"]
	pub.Publication.RuntimeRefs = nil
	f.releases["r3"] = pub
	facts, next, err = a.ListPanelResources(context.Background(), panelActor, q)
	if err != nil || next != nil || len(facts) != 0 {
		t.Fatal(facts, next, err)
	}
}

func TestPostgresPanelSearch(t *testing.T) {
	ctx, writer, reader := panelPostgresFixture(t)
	ids := []string{"00000000-1111-2222-3333-444444444441", "00000000-1111-2222-3333-444444444442",
		"00000000-1111-2222-3333-444444444443", "00000000-1111-2222-3333-444444444444"}
	f := panelTestSources()
	f.decisions = map[string]PanelDecision{}
	// Isolated reviewed catalog rows; these external references do not point to
	// published artifacts or live endpoints and cannot be used for execution.
	kinds := []string{"MCP", "SKILL", "MODEL", "SKILL"}
	for i, id := range ids {
		project := "project"
		if i == 3 {
			project = "other-project"
		}
		var originID, originObject any
		if kinds[i] == "MODEL" {
			originID, originObject = "00000000-1111-2222-3333-555555555555", "isolated-model-reference"
		}
		if _, err := writer.ExecContext(ctx, `INSERT INTO cp_catalog.resources
			(tenant_id,id,kind,resource_key,name,owner_ref,group_ref,project_ref,origin_connection_id,origin_object_ref) VALUES
			('tenant',$1,$2,$3,'shared name','owner','group',$4,$5,$6)`,
			id, kinds[i], fmt.Sprintf("key-%d", i), project, originID, originObject); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.ExecContext(ctx, `INSERT INTO cp_catalog.panel_reviewed_resources
			(tenant_id,environment_ref,resource_id,reviewed_revision,reviewed_summary,review_ref) VALUES
			('tenant','test',$1,1,'reviewed summary','review-1')`, id); err != nil {
			t.Fatal(err)
		}
		f.decisions[id] = PanelDecision{Ref: PanelReadRef{ID: id, Revision: "1"},
			ScopeRevision: panelActor.ScopeRevision, Discover: i != 1,
			Consume: "REQUESTABLE", Actions: []string{"resource.access.request"}}
	}
	store, err := NewPostgresPanelCatalog(reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewScannedPanelAuthority(store, f, f, bytes.Repeat([]byte{7}, 32), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewPanelReadHandler(f, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2, 3} {
		_, raw := panelCall(t, h, "GET", "?kind="+kinds[i]+"&q=reviewed", true, 200, 0)
		items := raw.(map[string]any)["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["id"] != ids[i] || items[0].(map[string]any)["kind"] != kinds[i] {
			t.Fatalf("unexpected %s projection: %v", kinds[i], items)
		}
		_, detail := panelCall(t, h, "GET", "/"+ids[i], true, 200, 0)
		if detail.(map[string]any)["kind"] != kinds[i] {
			t.Fatalf("unexpected %s detail: %v", kinds[i], detail)
		}
	}
	panelCall(t, h, "GET", "/"+ids[1], true, 404, 404001)
	base := "?project_ref=project&limit=1&q=reviewed"
	_, raw := panelCall(t, h, "GET", base, true, 200, 0)
	page := raw.(map[string]any)
	if items := page["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != ids[0] {
		t.Fatal(page)
	}
	cursor := page["next_cursor"].(string)
	_, raw = panelCall(t, h, "GET", base+"&cursor="+cursor, true, 200, 0)
	page = raw.(map[string]any)
	if items := page["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != ids[2] ||
		page["next_cursor"] != nil {
		t.Fatal(page)
	}
	d := f.decisions[ids[2]]
	d.Discover = false
	f.decisions[ids[2]] = d
	panelCall(t, h, "GET", base+"&cursor="+cursor, true, 400, 400003)
	_, raw = panelCall(t, h, "GET", base, true, 200, 0)
	page = raw.(map[string]any)
	if len(page["items"].([]any)) != 1 || page["next_cursor"] != nil {
		t.Fatal(page)
	}
}

func TestPanelScanOverflow(t *testing.T) {
	f, a, _ := scanTestAuthority(t)
	for i := range maxPanelCandidates {
		addScanRow(f.panelSourcesFixture, fmt.Sprintf("extra-%d", i), false)
	}
	q := PanelQuery{PanelScope: PanelScope{Environment: panelActor.Environment}, Limit: 1}
	facts, next, err := a.ListPanelResources(context.Background(), panelActor, q)
	if facts != nil || next != nil || err != DependencyDown {
		t.Fatal("incomplete scan accepted", facts, next, err)
	}
}
