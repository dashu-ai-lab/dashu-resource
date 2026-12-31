package resourcecatalog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The fixture models the remaining external authorities; only the entitlement
// data in TestPostgresPanelEntitlements comes from the real IAM database.
type entitlementPolicyFixture struct {
	groups                                        []string
	identityDown, sourceDown, sourceDenied, stale bool
	evaluations                                   int
	directOnly                                    bool
}

func (f *entitlementPolicyFixture) ResolvePanelMembership(_ context.Context, p Principal) (PanelMembership, error) {
	if f.identityDown {
		return PanelMembership{}, PolicyDown
	}
	return PanelMembership{p, f.groups}, nil
}
func (f *entitlementPolicyFixture) CheckPanelFilters(_ context.Context, _ Principal, _ PanelQuery, rows []PanelEntitlement) error {
	for _, row := range rows {
		if row.Kind == "ROLE" && row.Resource == "" && row.Subject == "employee" {
			return nil
		}
	}
	return Forbidden
}
func (f *entitlementPolicyFixture) EvaluatePanelAccess(_ context.Context, p Principal, _ PanelScope, records []PanelCatalogRecord, rows map[PanelEntitlementTarget][]PanelEntitlement) (map[string]PanelDecision, error) {
	f.evaluations++
	if f.sourceDown {
		return nil, PolicyDown
	}
	out := map[string]PanelDecision{}
	for _, record := range records {
		d := PanelDecision{Ref: record.Ref, ScopeRevision: p.ScopeRevision, Consume: "DENIED", Actions: []string{}}
		for _, e := range rows[PanelEntitlementTarget{record.Ref.ID, record.Project}] {
			if f.directOnly {
				if e.Kind == "GRANT" && e.Subject == p.Subject && e.Resource == record.Ref.ID && e.Tool == "" && !f.sourceDenied {
					if slices.Contains(e.Actions, "resource.read") {
						d.Discover = true
						d.Actions = append(d.Actions, "resource.read")
					}
					if slices.Contains(e.Actions, "resource.consume") {
						d.Consume = "ALLOWED"
						d.Actions = append(d.Actions, "resource.consume")
					}
				}
				continue
			}
			if e.Kind == "ROLE" && e.Subject == "group-1" && !f.sourceDenied {
				d.Discover = true
				d.Actions = []string{"resource.read"}
			}
		}
		if f.stale {
			d.Ref.Revision = "stale"
		}
		out[record.Ref.ID] = d
	}
	return out, nil
}

// The three writers seed only disposable owner databases. TLS identity and final
// source/compatibility policies are fixtures; this is not a product launch path.
func TestPostgresPanelDirectGrantAndPublication(t *testing.T) {
	ctx, catalogWriter, catalogReader := panelPostgresFixture(t)
	_, iamWriter, iamReader := panelDatabaseFixture(t, "authorization_service.sql", "authorization_panel_read.sql", "grant_authorization_panel_read.sql")
	_, releaseWriter, releaseReader := panelDatabaseFixture(t, "release_service.sql", "release_panel_read.sql", "grant_release_panel_read.sql")
	catalogExec := func(q string, args ...any) {
		t.Helper()
		if _, err := catalogWriter.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	iamExec := func(q string, args ...any) {
		t.Helper()
		if _, err := iamWriter.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	releaseExec := func(q string, args ...any) {
		t.Helper()
		if _, err := releaseWriter.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const grantedEmployee = "employee-catalog-reader"
	const controlEmployee = "employee-catalog-control"
	const sourceRef = "00000000-1111-2222-3333-555555555555"
	digest := strings.Repeat("a", 64)
	type catalogSample struct{ kind, id, version, operation string }
	var samples []catalogSample
	uid := func(i int) string { return fmt.Sprintf("00000000-1111-2222-3333-%012d", 555000+i) }
	for i, kind := range []string{"MODEL", "SKILL", "MCP"} {
		id, binding, cfg, version, op := uid(i*10), uid(i*10+1), uid(i*10+2), uid(i*10+3), uid(i*10+4)
		catalogExec(`INSERT INTO cp_catalog.resources(tenant_id,id,kind,resource_key,name,owner_ref,group_ref,origin_connection_id,origin_object_ref)
			VALUES ('tenant',$1,$2,$3,$4,'test-owner','test-group',$5,$3)`, id, kind, "isolated-"+strings.ToLower(kind), "Isolated "+kind, sourceRef)
		catalogExec(`INSERT INTO cp_catalog.panel_reviewed_resources(tenant_id,environment_ref,resource_id,reviewed_revision,reviewed_summary,review_ref)
			VALUES ('tenant','test',$1,1,'isolated catalog sample','test-review')`, id)
		for j, action := range []string{"resource.read", "resource.consume"} {
			ref := fmt.Sprintf("isolated-approval-%d-%d", i, j)
			iamExec(`INSERT INTO iam.resource_grants(tenant_id,subject_ref,resource_ref,environment_ref,action,approval_ref,approval_consumption_ref,input_digest,expires_at)
				VALUES ('tenant',$1,$2,'test',$3,$4,$5,$6,now()+interval '1 hour')`, grantedEmployee, id, action, ref, ref+"-receipt", digest)
		}
		releaseExec(`INSERT INTO cp_delivery.bindings(tenant_id,id,resource_id,environment_ref,lane_key) VALUES ('tenant',$1,$2,'test','blue')`, binding, id)
		releaseExec(`INSERT INTO cp_delivery.binding_versions(tenant_id,id,binding_id,resource_kind,version_no,environment_kind,config,targets,created_by)
			SELECT 'tenant',$1,$2,$3::varchar,1,'TEST',
			  CASE WHEN $3::varchar='MCP' THEN '{"discovery_mode":"FIXED","endpoint":"https://mcp.example.invalid"}'::jsonb ELSE '{}'::jsonb END,
			  CASE WHEN $3::varchar='MCP' THEN jsonb_build_object('market', target || '{"role":"MARKET"}'::jsonb, 'gateway', target || '{"role":"GATEWAY"}'::jsonb)
			       ELSE jsonb_build_object('target',target) END,'test-publisher'
			FROM (SELECT jsonb_build_object('connection_id',$4::text,'mode','MANAGED','required',true) AS target) target_config`, cfg, binding, kind, sourceRef)
		releaseExec(`UPDATE cp_delivery.binding_versions SET state='SEALED',digest=$1,sealed_at=now() WHERE tenant_id='tenant' AND id=$2`, digest, cfg)
		releaseExec(`INSERT INTO cp_delivery.operations(tenant_id,id,binding_id,resource_id,environment_ref,version_id,version_digest,binding_version_id,approval_ref,audit_intent_ref,actor_ref,action,generation,input_digest)
			VALUES ('tenant',$1,$2,$3,'test',$4,$5,$6,$1::uuid::text,'test-audit','test-publisher','PUBLISH',1,$5)`, op, binding, id, version, digest, cfg)
		releaseExec(`INSERT INTO cp_delivery.receipts(tenant_id,operation_id,target_key,expected_digest)
			SELECT tenant_id,$1,k,$2 FROM cp_delivery.binding_versions, jsonb_object_keys(targets) AS keys(k)
			WHERE tenant_id='tenant' AND id=$3`, op, digest, cfg)
		releaseExec(`UPDATE cp_delivery.operations SET status='QUEUED',consume_receipt_ref='test-consumed' WHERE tenant_id='tenant' AND id=$1`, op)
		releaseExec(`UPDATE cp_delivery.operations SET status='APPLYING' WHERE tenant_id='tenant' AND id=$1`, op)
		samples = append(samples, catalogSample{kind, id, version, op})
	}
	policy := &entitlementPolicyFixture{groups: []string{}, directOnly: true}
	publication := &publicationPolicyFixture{}
	authority, err := NewPostgresScannedPanelAuthority(catalogReader, iamReader, releaseReader, policy, policy, publication, []byte(strings.Repeat("k", 32)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	handlerFor := func(employee string) http.Handler {
		t.Helper()
		auth, _ := panelIdentityFixture(t, panelScopeFunc(func(_ context.Context, subject PanelSubject) (PanelAuthorizedScope, error) {
			return PanelAuthorizedScope{Subject: subject, Revision: panelActor.ScopeRevision}, nil
		}), func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Replace(panelIdentitySuccess, `"employee_id":"employee"`, `"employee_id":"`+employee+`"`, 1)))
		})
		h, err := NewPanelReadHandler(auth, authority)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	granted, control := handlerFor(grantedEmployee), handlerFor(controlEmployee)
	for _, row := range samples {
		_, blocked := panelServe(t, granted, onlinePanelRequest("/"+row.id), 200, 0)
		if b := blocked.(map[string]any); b["access_state"] != "BLOCKED" || b["active_version_id"] != nil {
			t.Fatal(b)
		}
		releaseExec(`UPDATE cp_delivery.receipts SET status='VERIFIED',observed_generation=1,observed_digest=expected_digest,checked_at=now() WHERE tenant_id='tenant' AND operation_id=$1`, row.operation)
		releaseExec(`UPDATE cp_delivery.operations SET status='VERIFYING' WHERE tenant_id='tenant' AND id=$1`, row.operation)
		releaseExec(`UPDATE cp_delivery.operations SET status='SUCCEEDED',finished_at=now() WHERE tenant_id='tenant' AND id=$1`, row.operation)
	}
	for _, row := range samples {
		query := "?kind=" + row.kind + "&available=true&q=isolated"
		_, data := panelServe(t, granted, onlinePanelRequest(query), 200, 0)
		items := data.(map[string]any)["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["id"] != row.id {
			t.Fatal(data)
		}
		_, data = panelServe(t, granted, onlinePanelRequest("/"+row.id), 200, 0)
		if item := data.(map[string]any); item["active_version_id"] != row.version || item["access_state"] != "AVAILABLE" || item["compatibility"] != "COMPATIBLE" {
			t.Fatal(item)
		}
		_, data = panelServe(t, control, onlinePanelRequest(query), 200, 0)
		if len(data.(map[string]any)["items"].([]any)) != 0 {
			t.Fatal(data)
		}
		panelServe(t, control, onlinePanelRequest("/"+row.id), 404, 404001)
	}
	const pageQuery = "?available=true&limit=1"
	_, data := panelServe(t, granted, onlinePanelRequest(pageQuery), 200, 0)
	cursor := data.(map[string]any)["next_cursor"].(string)
	iamExec(`UPDATE iam.resource_grants SET revoked_at=now() WHERE tenant_id='tenant' AND subject_ref=$1 AND resource_ref=$2`, grantedEmployee, samples[0].id)
	panelServe(t, granted, onlinePanelRequest(pageQuery+"&cursor="+cursor), 400, 400003)
	panelServe(t, granted, onlinePanelRequest("/"+samples[0].id), 404, 404001)
	panelServe(t, granted, onlinePanelRequest("/"+samples[1].id), 200, 0)
}

func TestPostgresPanelEntitlements(t *testing.T) {
	ctx, writer, reader := panelDatabaseFixture(t, "authorization_service.sql", "authorization_panel_read.sql", "grant_authorization_panel_read.sql")
	reader.SetMaxOpenConns(1)
	const id = "00000000-1111-2222-3333-444444444444"
	const other = "00000000-1111-2222-3333-444444444445"
	const role = "00000000-1111-2222-3333-444444444446"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := writer.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO iam.roles(tenant_id,id,role_key,name,actions) VALUES ('tenant',$1,'member','member',ARRAY['resource.read']),('other',$1,'member','member',ARRAY['resource.edit'])`, role)
	exec(`INSERT INTO iam.role_bindings(tenant_id,role_id,subject_ref,resource_ref,environment_ref,project_ref,created_by,created_at,expires_at,revoked_at) VALUES
 ('tenant',$1,'group-1',$2,'test','project','admin',now()-interval '2 hours',now()+interval '1 hour',NULL),
 ('tenant',$1,'employee',NULL,'test',NULL,'admin',now()-interval '2 hours',NULL,NULL),
 ('tenant',$1,'employee',$2,'prod','project','admin',now()-interval '2 hours',NULL,NULL),
 ('tenant',$1,'employee',$2,'test','wrong','admin',now()-interval '2 hours',NULL,NULL),
 ('tenant',$1,'employee',$2,'test','project','admin',now()-interval '2 hours',now()-interval '1 hour',NULL),
 ('tenant',$1,'employee',$2,'test','project','admin',now()-interval '2 hours',NULL,now()-interval '1 hour'),
 ('tenant',$1,'employee',$2,'test','project','admin',now()+interval '1 hour',NULL,NULL),
 ('tenant',$1,'outsider',$2,'test','project','admin',now()-interval '2 hours',NULL,NULL),
 ('other',$1,'employee',$2,'test','project','admin',now()-interval '2 hours',NULL,NULL)`, role, id)
	exec(`INSERT INTO iam.resource_grants(tenant_id,subject_ref,resource_ref,environment_ref,project_ref,action,tool_key,approval_ref,approval_consumption_ref,input_digest,expires_at) VALUES ('tenant','employee',$1,'test','project','tool.call','tool-1','approval-1','consume-1',$2,now()+interval '1 hour')`, id, strings.Repeat("a", 64))
	if _, err := reader.ExecContext(ctx, `SELECT * FROM iam.resource_grants`); err == nil {
		t.Fatal("base grant table readable")
	}
	if _, err := reader.ExecContext(ctx, `UPDATE iam.roles SET enabled=false`); err == nil {
		t.Fatal("role table writable")
	}
	store, err := NewPostgresPanelEntitlements(reader)
	if err != nil {
		t.Fatal(err)
	}
	p := panelActor
	target := PanelEntitlementTarget{id, "project"}
	second := PanelEntitlementTarget{other, "project"}
	read := func() map[PanelEntitlementTarget][]PanelEntitlement {
		t.Helper()
		rows, err := store.ReadPanelEntitlements(ctx, p, []string{p.Subject, "group-1"}, []PanelEntitlementTarget{target, second})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rows := read()
	if len(rows[target]) != 3 || len(rows[second]) != 1 {
		t.Fatal(rows)
	}
	for _, row := range rows[target] {
		if row.Kind == "GRANT" && (row.Tool != "tool-1" || row.Approval != "approval-1" || row.Consumption != "consume-1" || row.InputDigest != strings.Repeat("a", 64)) {
			t.Fatal(row)
		}
	}
	var count int
	if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM iam.panel_entitlements`).Scan(&count); err != nil || count != 0 {
		t.Fatal("scope leaked", count, err)
	}
	f := &entitlementPolicyFixture{groups: []string{"group-1"}}
	access, err := NewLivePanelAccess(f, store, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLivePanelAccess(f, store, nil); err == nil {
		t.Fatal("accepted no final policy")
	}
	rec := PanelCatalogRecord{Ref: PanelReadRef{id, "1"}, Tenant: p.Tenant, Environment: p.Environment, Project: "project", Kind: "SKILL", Name: "name", ReviewedSummary: "reviewed", Status: "REGISTERED"}
	scope := PanelScope{Environment: p.Environment}
	check := func(want bool, wantErr error) {
		t.Helper()
		d, err := access.DecidePanelAccess(ctx, p, scope, []PanelCatalogRecord{rec})
		if !errors.Is(err, wantErr) || (err == nil && d[id].Discover != want) || (err != nil && d != nil) {
			t.Fatal(d, err, want, wantErr)
		}
	}
	// Compose the two distinct domain databases with the actual panel handler.
	_, catalogWriter, catalogReader := panelPostgresFixture(t)
	if _, err := catalogWriter.ExecContext(ctx, `INSERT INTO cp_catalog.resources(tenant_id,id,kind,resource_key,name,owner_ref,group_ref,project_ref) VALUES ('tenant',$1,'MCP','key1','name','owner','group','project')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogWriter.ExecContext(ctx, `INSERT INTO cp_catalog.panel_reviewed_resources(tenant_id,environment_ref,resource_id,reviewed_revision,reviewed_summary,review_ref) VALUES ('tenant','test',$1,1,'reviewed','review-1')`, id); err != nil {
		t.Fatal(err)
	}
	catalog, err := NewPostgresPanelCatalog(catalogReader)
	if err != nil {
		t.Fatal(err)
	}
	fixture := panelTestSources()
	fixture.ids = []string{id}
	authority, err := NewPanelAuthority(fixture, catalog, access, fixture)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewPanelReadHandler(fixture, authority)
	if err != nil {
		t.Fatal(err)
	}
	// All three read projections come from separate, restricted SQL pools.
	// The online verifier below uses mTLS to an Identity fixture; membership,
	// scope and policy decisions are still fixtures.
	_, _, releaseReader := panelDatabaseFixture(t, "release_service.sql", "release_panel_read.sql", "grant_release_panel_read.sql")
	key := []byte(strings.Repeat("k", 32))
	publication := &publicationPolicyFixture{}
	if _, err := NewPostgresScannedPanelAuthority(catalogReader, catalogReader, releaseReader, f, f, publication, key, time.Now); err == nil {
		t.Fatal("accepted shared reader pool")
	}
	if _, err := NewPostgresScannedPanelAuthority(catalogReader, reader, releaseReader, f, f, nil, key, time.Now); err == nil {
		t.Fatal("accepted missing publication authority")
	}
	scanned, err := NewPostgresScannedPanelAuthority(catalogReader, reader, releaseReader, f, f, publication, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := panelIdentityFixture(t, panelScopeFunc(func(_ context.Context, subject PanelSubject) (PanelAuthorizedScope, error) {
		return PanelAuthorizedScope{Subject: subject, Revision: panelActor.ScopeRevision}, nil
	}), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(panelIdentitySuccess)) })
	scannedHandler, err := NewPanelReadHandler(auth, scanned)
	if err != nil {
		t.Fatal(err)
	}
	list := func(want int) {
		t.Helper()
		rows, next, err := scanned.ListPanelResources(ctx, p, PanelQuery{PanelScope: scope, Limit: 10})
		if err != nil || next != nil || len(rows) != want || (want == 1 && rows[0].ID != id) {
			t.Fatalf("list got %v, next %v, error %v; want %d rows", rows, next, err, want)
		}
	}
	check(true, nil)
	list(1)
	panelServe(t, scannedHandler, onlinePanelRequest("/"+id), 200, 0)
	panelCall(t, handler, "GET", "/"+id, true, 200, 0)
	f.sourceDenied = true
	check(false, nil)
	f.sourceDenied = false
	f.sourceDown = true
	check(false, PolicyDown)
	panelServe(t, scannedHandler, onlinePanelRequest(""), 503, 503002)
	panelCall(t, handler, "GET", "/"+id, true, 503, 503002)
	f.sourceDown = false
	f.stale = true
	check(false, PolicyDown)
	f.stale = false
	f.groups = []string{}
	check(false, nil)
	list(0)
	panelServe(t, scannedHandler, onlinePanelRequest("/"+id), 404, 404001)
	f.groups = nil
	calls := f.evaluations
	check(false, PolicyDown)
	if f.evaluations != calls {
		t.Fatal("unknown groups reached policy")
	}
	f.groups = []string{"group-1"}
	check(true, nil)
	list(1)
	exec(`UPDATE iam.role_bindings SET revoked_at=now() WHERE tenant_id='tenant' AND subject_ref='group-1'`)
	check(false, nil)
	list(0)
	panelServe(t, scannedHandler, onlinePanelRequest("/"+id), 404, 404001)
	panelCall(t, handler, "GET", "/"+id, true, 404, 404001)
	panelCall(t, handler, "GET", "", true, 503, 503002)
	exec(`UPDATE iam.resource_grants SET revoked_at=now() WHERE tenant_id='tenant' AND approval_ref='approval-1'`)
	if got := read(); len(got[target]) != 1 {
		t.Fatal(got)
	}
	q := PanelQuery{PanelScope: scope, Project: "project", Owner: "owner"}
	if err := access.AuthorizePanelFilters(ctx, p, q); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE iam.roles SET enabled=false,revision=revision+1 WHERE tenant_id='tenant' AND id=$1`, role)
	if err := access.AuthorizePanelFilters(ctx, p, q); !errors.Is(err, Forbidden) {
		t.Fatal(err)
	}
	if got := read(); len(got[target]) != 0 || got[target] == nil {
		t.Fatal(got)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	check(false, PolicyDown)
}
