package resourcecatalog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type publicationPolicyFixture struct {
	calls                        int
	down, stale, hidden, blocked bool
}

func (f *publicationPolicyFixture) EvaluatePanelPublication(_ context.Context, p Principal, _ PanelScope, ref PanelReadRef, b PanelBindingEvidence) (PanelPublicationDecision, error) {
	f.calls++
	if f.down {
		return PanelPublicationDecision{}, DependencyDown
	}
	d := PanelPublicationDecision{Ref: ref, ScopeRevision: p.ScopeRevision, Binding: b, State: "READY", Compatibility: "COMPATIBLE", VersionVisible: !f.hidden, RuntimeRefs: []string{"runtime-1"}}
	if f.hidden {
		d.RuntimeRefs = []string{}
	}
	if f.blocked {
		d.State = "BLOCKED"
	}
	if f.stale {
		d.Binding.Generation--
	}
	return d, nil
}

func TestPostgresPanelRelease(t *testing.T) {
	ctx, writer, reader := panelDatabaseFixture(t, "release_service.sql", "release_panel_read.sql", "grant_release_panel_read.sql")
	reader.SetMaxOpenConns(1)
	const resource = "00000000-1111-2222-3333-444444444444"
	const absent = "00000000-1111-2222-3333-444444444445"
	const binding = "00000000-1111-2222-3333-444444444446"
	const version = "00000000-1111-2222-3333-444444444447"
	const config = "00000000-1111-2222-3333-444444444448"
	const publish = "00000000-1111-2222-3333-444444444449"
	const disable = "00000000-1111-2222-3333-444444444450"
	const rollback = "00000000-1111-2222-3333-444444444451"
	digest := strings.Repeat("a", 64)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := writer.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO cp_delivery.bindings(tenant_id,id,resource_id,environment_ref,lane_key) VALUES ('tenant',$1,$2,'test','blue'),('other',$1,$2,'test','private')`, binding, resource)
	exec(`INSERT INTO cp_delivery.binding_versions(tenant_id,id,binding_id,resource_kind,version_no,environment_kind,config,targets,created_by) VALUES ('tenant',$1,$2,'SKILL',1,'TEST','{}','{"target":{"connection_id":"00000000-1111-2222-3333-444444444456","mode":"MANAGED","required":true}}','admin')`, config, binding)
	exec(`UPDATE cp_delivery.binding_versions SET state='SEALED',digest=$1,sealed_at=now() WHERE tenant_id='tenant' AND id=$2`, digest, config)
	if _, err := reader.ExecContext(ctx, `SELECT * FROM cp_delivery.operations`); err == nil {
		t.Fatal("reader can access operation table")
	}
	if _, err := reader.ExecContext(ctx, `UPDATE cp_delivery.bindings SET serving=false`); err == nil {
		t.Fatal("reader can change serving")
	}
	store, err := NewPostgresPanelBindings(reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := &publicationPolicyFixture{}
	release, err := NewLivePanelRelease(store, policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLivePanelRelease(store, nil); err == nil {
		t.Fatal("accepted missing runtime/visibility authority")
	}
	p := panelActor
	ref := PanelReadRef{resource, "1"}
	scope := PanelScope{Environment: p.Environment}
	read := func(scope PanelScope, wantLive bool, wantVersion string, wantErr error) PanelPublication {
		t.Helper()
		out, err := release.ReadPanelReleases(ctx, p, scope, []PanelReadRef{ref, {absent, "1"}})
		if !errors.Is(err, wantErr) {
			t.Fatal(err, wantErr)
		}
		if err != nil {
			if out != nil {
				t.Fatal(out)
			}
			return PanelPublication{}
		}
		v := out[resource]
		missing := out[absent]
		if v.Ref != ref || v.ScopeRevision != p.ScopeRevision || v.Publication.Live != wantLive || v.Publication.Version != wantVersion || missing.Publication.Live || missing.Publication.Lane != "" || !missing.Publication.Blocked {
			t.Fatal(out)
		}
		return v.Publication
	}
	v := read(scope, false, "", nil)
	if v.Lane != "blue" || !v.Blocked || policy.calls != 0 {
		t.Fatal(v, policy.calls)
	}
	// A real operation transitions through authorization, required target receipt,
	// apply, verify and success; only success advances the durable active pointer.
	admit := func(id, action string, generation int) {
		t.Helper()
		exec(`INSERT INTO cp_delivery.operations(tenant_id,id,binding_id,resource_id,environment_ref,version_id,version_digest,binding_version_id,approval_ref,audit_intent_ref,actor_ref,action,generation,input_digest) VALUES ('tenant',$1,$2,$3,'test',$4,$5,$6,$1::uuid::text,'audit','admin',$7,$8,$5)`, id, binding, resource, version, digest, config, action, generation)
		exec(`INSERT INTO cp_delivery.receipts(tenant_id,operation_id,target_key,expected_digest) VALUES ('tenant',$1,'target',$2)`, id, digest)
		exec(`UPDATE cp_delivery.operations SET status='QUEUED',consume_receipt_ref='consumed' WHERE tenant_id='tenant' AND id=$1`, id)
		exec(`UPDATE cp_delivery.operations SET status='APPLYING' WHERE tenant_id='tenant' AND id=$1`, id)
	}
	finish := func(id string, generation int) {
		t.Helper()
		exec(`UPDATE cp_delivery.receipts SET status='VERIFIED',observed_generation=$2,observed_digest=expected_digest,checked_at=now() WHERE tenant_id='tenant' AND operation_id=$1`, id, generation)
		exec(`UPDATE cp_delivery.operations SET status='VERIFYING' WHERE tenant_id='tenant' AND id=$1`, id)
		exec(`UPDATE cp_delivery.operations SET status='SUCCEEDED',finished_at=now() WHERE tenant_id='tenant' AND id=$1`, id)
	}
	admit(publish, "PUBLISH", 1)
	read(scope, false, "", nil)
	if _, err := writer.ExecContext(ctx, `UPDATE cp_delivery.receipts SET status='VERIFIED',observed_generation=2,observed_digest=expected_digest,checked_at=now() WHERE tenant_id='tenant' AND operation_id=$1`, publish); err == nil {
		t.Fatal("accepted a receipt for the wrong generation")
	}
	finish(publish, 1)
	v = read(scope, true, version, nil)
	if v.Blocked || v.Compatibility != "COMPATIBLE" || len(v.RuntimeRefs) != 1 {
		t.Fatal(v)
	}
	policy.hidden = true
	v = read(scope, true, "", nil)
	if len(v.RuntimeRefs) != 0 {
		t.Fatal(v)
	}
	policy.hidden = false
	policy.blocked = true
	v = read(scope, true, version, nil)
	if !v.Blocked {
		t.Fatal(v)
	}
	policy.blocked = false
	policy.stale = true
	read(scope, false, "", DependencyDown)
	policy.stale = false
	policy.down = true
	read(scope, false, "", DependencyDown)
	policy.down = false
	exec(`INSERT INTO cp_delivery.bindings(tenant_id,resource_id,environment_ref,lane_key) VALUES ('tenant',$1,'test','green'),('tenant',$1,'prod','blue')`, resource)
	v = read(scope, false, "", nil)
	if v.Lane != "" || v.Compatibility != "UNKNOWN" {
		t.Fatal(v)
	}
	blue := PanelScope{Environment: p.Environment, Lane: "blue"}
	read(blue, true, version, nil)
	missingLane := PanelScope{Environment: p.Environment, Lane: "missing"}
	v = read(missingLane, false, "", nil)
	if v.Lane != "" {
		t.Fatal(v)
	}
	// Actual panel handler with durable release source. Other domain facts in
	// this test are fixtures; no production compatibility or access is inferred.
	fixtures := panelTestSources()
	fixtures.ids = []string{resource}
	fixtures.rows = map[string]PanelCatalogRecord{resource: {Ref: ref, Tenant: p.Tenant, Environment: p.Environment, Kind: "SKILL", Name: "name", ReviewedSummary: "reviewed", Status: "REGISTERED"}}
	fixtures.decisions = map[string]PanelDecision{resource: {Ref: ref, ScopeRevision: p.ScopeRevision, Discover: true, Consume: "ALLOWED", Actions: []string{"resource.read"}}}
	authority, err := NewPanelAuthority(fixtures, fixtures, fixtures, release)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewPanelReadHandler(fixtures, authority)
	if err != nil {
		t.Fatal(err)
	}
	checkView := func(suffix, state string, active any) {
		t.Helper()
		_, raw := panelCall(t, h, "GET", suffix, true, 200, 0)
		v := raw.(map[string]any)
		if v["access_state"] != state || v["active_version_id"] != active {
			t.Fatal(v)
		}
	}
	checkView("/"+resource, "BLOCKED", nil)
	checkView("/"+resource+"?lane_key=blue", "AVAILABLE", version)
	admit(rollback, "ROLLBACK", 2)
	// A rollback can change real targets before the pointer advances. The old
	// serving=true pointer must not temporarily imply availability.
	rawBindings, err := store.ReadPanelBindings(ctx, p, blue, []PanelReadRef{ref})
	if err != nil || len(rawBindings[resource]) != 1 || !rawBindings[resource][0].Serving || !rawBindings[resource][0].Changing || rawBindings[resource][0].Generation != 1 {
		t.Fatal(rawBindings, err)
	}
	checkView("/"+resource+"?lane_key=blue", "BLOCKED", nil)
	finish(rollback, 2)
	checkView("/"+resource+"?lane_key=blue", "AVAILABLE", version)
	admit(disable, "DISABLE", 3)
	v = read(blue, false, "", nil)
	if !v.Blocked {
		t.Fatal(v)
	}
	checkView("/"+resource+"?lane_key=blue", "BLOCKED", nil)
	finish(disable, 3)
	read(blue, false, "", nil)
	var count int
	if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM cp_delivery.panel_binding_read`).Scan(&count); err != nil || count != 0 {
		t.Fatal("scope leaked", count, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	read(blue, false, "", DependencyDown)
}

func TestPostgresExecutionReleaseFences(t *testing.T) {
	ctx, writer, reader := panelDatabaseFixture(t, "release_service.sql", "release_panel_read.sql",
		"grant_release_panel_read.sql")
	f := ExecutionBindingFence{
		Resource: "00000000-1111-2222-3333-444444444441", Version: "00000000-1111-2222-3333-444444444442",
		Binding: "00000000-1111-2222-3333-444444444443", Digest: "sha256:" + strings.Repeat("a", 64), Generation: 1,
	}
	digest := strings.TrimPrefix(f.Digest, "sha256:")
	const cfg = "00000000-1111-2222-3333-444444444444"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := writer.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO cp_delivery.bindings(tenant_id,id,resource_id,environment_ref,lane_key)
		VALUES ('tenant',$1,$2,'test','blue'),('tenant',$3,$2,'test','green')`, f.Binding, f.Resource,
		"00000000-1111-2222-3333-444444444445")
	exec(`INSERT INTO cp_delivery.binding_versions
		(tenant_id,id,binding_id,resource_kind,version_no,environment_kind,config,targets,created_by)
		VALUES ('tenant',$1,$2,'SKILL',1,'TEST','{}',
		'{"target":{"connection_id":"00000000-1111-2222-3333-444444444456","mode":"MANAGED","required":true}}',
		'admin')`, cfg, f.Binding)
	exec(`UPDATE cp_delivery.binding_versions SET state='SEALED',digest=$1,sealed_at=now() WHERE id=$2`, digest, cfg)
	store, err := NewPostgresPanelBindings(reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action   string
		gen      int64
		after    error
		oldFence bool
	}{
		{"PUBLISH", 1, nil, false}, {"ROLLBACK", 2, nil, true}, {"DISABLE", 3, Conflict, true},
	} {
		t.Run(tc.action, func(t *testing.T) {
			op := fmt.Sprintf("00000000-1111-2222-3333-44444444446%d", tc.gen)
			finish := stageExecutionRelease(exec, f, cfg, op, tc.action, digest, tc.gen)
			expectExecutionFence(t, ctx, store, f, Conflict)
			finish()
			if tc.oldFence {
				expectExecutionFence(t, ctx, store, f, Conflict)
			}
			f.Generation = tc.gen
			expectExecutionFence(t, ctx, store, f, tc.after)
			if tc.action == "PUBLISH" {
				checkExecutionFence(t, ctx, store, f)
			}
		})
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	expectExecutionFence(t, ctx, store, f, DependencyDown)
}

func stageExecutionRelease(exec func(string, ...any), f ExecutionBindingFence, cfg, op, action, digest string,
	gen int64) func() {
	exec(`INSERT INTO cp_delivery.operations
		(tenant_id,id,binding_id,resource_id,environment_ref,version_id,version_digest,binding_version_id,
		approval_ref,audit_intent_ref,actor_ref,action,generation,input_digest)
		VALUES ('tenant',$1,$2,$3,'test',$4,$5,$6,$1::uuid::text,'audit','admin',$7,$8,$5)`,
		op, f.Binding, f.Resource, f.Version, digest, cfg, action, gen)
	exec(`INSERT INTO cp_delivery.receipts(tenant_id,operation_id,target_key,expected_digest)
		VALUES ('tenant',$1,'target',$2)`, op, digest)
	exec(`UPDATE cp_delivery.operations SET status='QUEUED',consume_receipt_ref='consumed' WHERE id=$1`, op)
	exec(`UPDATE cp_delivery.operations SET status='APPLYING' WHERE id=$1`, op)
	return func() {
		exec(`UPDATE cp_delivery.receipts SET status='VERIFIED',observed_generation=$2,
			observed_digest=expected_digest,checked_at=now() WHERE operation_id=$1`, op, gen)
		exec(`UPDATE cp_delivery.operations SET status='VERIFYING' WHERE id=$1`, op)
		exec(`UPDATE cp_delivery.operations SET status='SUCCEEDED',finished_at=now() WHERE id=$1`, op)
	}
}

func expectExecutionFence(t *testing.T, ctx context.Context, store *PostgresPanelBindings,
	fence ExecutionBindingFence, want error) {
	t.Helper()
	if err := store.CheckExecutionBindings(ctx, "tenant", "test", "blue", []ExecutionBindingFence{fence}); err != want {
		t.Fatalf("release check got %v, want %v", err, want)
	}
}

func checkExecutionFence(t *testing.T, ctx context.Context, store *PostgresPanelBindings, f ExecutionBindingFence) {
	t.Helper()
	changed := f
	changed.Digest = "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, tenant, lane string
		entries            []ExecutionBindingFence
		want               error
	}{
		{"exact pointer", "tenant", "blue", []ExecutionBindingFence{f}, nil},
		{"digest changed", "tenant", "blue", []ExecutionBindingFence{changed}, Conflict},
		{"other tenant", "other", "blue", []ExecutionBindingFence{f}, Conflict},
		{"other lane", "tenant", "green", []ExecutionBindingFence{f}, Conflict},
		{"missing lane", "tenant", "", []ExecutionBindingFence{f}, DependencyDown},
		{"duplicate resource", "tenant", "blue", []ExecutionBindingFence{f, f}, DependencyDown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.CheckExecutionBindings(ctx, tc.tenant, "test", tc.lane, tc.entries)
			if err != tc.want {
				t.Fatalf("release check got %v, want %v", err, tc.want)
			}
		})
	}
}
