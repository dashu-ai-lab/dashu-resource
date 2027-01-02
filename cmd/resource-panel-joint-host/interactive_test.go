package main

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	catalog "github.com/dashu-ai-lab/dashu-resource/internal/resource-catalog"
)

func TestChatGrantOrder(t *testing.T) {
	p := catalog.Principal{Tenant: "local-test", Subject: "joint-employee", Environment: "local-managed"}
	row := catalog.PanelCatalogRecord{Ref: catalog.PanelReadRef{ID: chatResource}, Project: "joint-project"}
	grant := catalog.PanelEntitlement{
		Kind: "GRANT", Tenant: p.Tenant, Subject: p.Subject, Environment: p.Environment, Project: row.Project,
		Resource: chatResource, Approval: "approval", Consumption: "evidence", InputDigest: "digest",
	}
	read, consume := grant, grant
	read.Actions, consume.Actions = []string{actionDiscover}, []string{actionConsume}
	for _, grants := range [][]catalog.PanelEntitlement{{read, consume}, {consume, read}, {read, read, consume}} {
		key := catalog.PanelEntitlementTarget{Resource: chatResource, Project: row.Project}
		decisions, err := (jointEntitlementPolicy{}).EvaluatePanelAccess(context.Background(), p,
			catalog.PanelScope{Environment: p.Environment}, []catalog.PanelCatalogRecord{row},
			map[catalog.PanelEntitlementTarget][]catalog.PanelEntitlement{key: grants})
		d := decisions[chatResource]
		if err != nil || !d.Discover || d.Consume != "ALLOWED" || len(d.Actions) != 2 {
			t.Fatalf("grant order changed permission: %+v, %v", d, err)
		}
	}
}

// 只读探针：由隔离夹具控制发布、撤权和版本变化，不从测试代码改写业务表。
func TestChatPolicyPostgres(t *testing.T) {
	if os.Getenv("CHAT_TEST_CATALOG_DSN") == "" {
		t.Skip("requires isolated resource panel fixture")
	}
	open := func(name string) *sql.DB {
		db, err := sql.Open(pgDriver, os.Getenv(name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	catalogDB, iamDB, releaseDB := open("CHAT_TEST_CATALOG_DSN"), open("CHAT_TEST_IAM_DSN"), open("CHAT_TEST_RELEASE_DSN")
	q := chatCheck{
		Tenant: "local-test", Environment: "local-managed", Employee: "joint-employee", Resource: chatResource,
		Version: "5d729d84-0cd4-4821-880b-a4a877026f90",
		Digest:  "sha256:e338141df8dfa0b23f41191f5b304264b1b92689f8f3c658fda7580b17854136",
	}
	authority, err := catalog.NewPostgresScannedPanelAuthority(catalogDB, iamDB, releaseDB,
		jointPanelMembers{db: iamDB, tenant: q.Tenant, environment: q.Environment}, jointEntitlementPolicy{},
		jointPublicationPolicy{db: releaseDB}, make([]byte, 32), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := catalog.NewPostgresPanelBindings(releaseDB)
	if err != nil {
		t.Fatal(err)
	}
	policy := chatPolicy{open: releaseDB, bindings: bindings}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := policy.allows(ctx, q)
	if got != (os.Getenv("CHAT_TEST_EXPECT") == "allow") || ctx.Err() != nil {
		p := catalog.Principal{Tenant: q.Tenant, Environment: q.Environment, Subject: q.Employee, Client: "identity-api", Project: "joint-project", ScopeRevision: "scope-rev-1"}
		f, readErr := authority.GetPanelResource(ctx, p, catalog.PanelScope{Environment: q.Environment, Lane: chatLane}, q.Resource)
		t.Fatalf("model permission=%v, expected %s, context=%v, fact=%+v, publication=%+v, err=%v", got, os.Getenv("CHAT_TEST_EXPECT"), ctx.Err(), f, f.Publication, readErr)
	}
	// 平台开放规则：换一个有效员工仍应放行，逐人授权不作为对话准入条件。
	q.Employee = "joint-reviewer"
	if policy.allows(ctx, q) != (os.Getenv("CHAT_TEST_EXPECT") == "allow") {
		t.Fatal("platform-open model must not depend on per-employee grants")
	}
	q.Employee = "joint-employee"
	for _, field := range []*string{&q.Tenant, &q.Environment, &q.Version, &q.Digest, &q.Resource} {
		value := *field
		*field = value + "0"
		if policy.allows(ctx, q) {
			t.Fatal("accepted mismatched target or subject")
		}
		*field = value
	}
}
