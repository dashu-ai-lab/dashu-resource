package resourcecatalog

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func panelPostgresFixture(t *testing.T) (context.Context, *sql.DB, *sql.DB) {
	t.Helper()
	return panelDatabaseFixture(t, "resource_service.sql", "resource_panel_read.sql", "grant_resource_panel_read.sql")
}

func panelDatabaseFixture(t *testing.T, migrations ...string) (context.Context, *sql.DB, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("RESOURCE_PANEL_TEST_POSTGRES_DSN")
	if dsn == "" || testing.Short() {
		t.Skip("set RESOURCE_PANEL_TEST_POSTGRES_DSN for isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid PostgreSQL test configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = admin.Close() })
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	name := "panel_" + hex.EncodeToString(b[:])
	quote := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	owner, reader := quote(name+"_owner"), quote(name+"_reader")
	execSQL := func(db *sql.DB, query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	execSQL(admin, "CREATE ROLE "+owner+" NOLOGIN NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP ROLE " + owner); err != nil {
			t.Error(err)
		}
	})
	execSQL(admin, "CREATE ROLE "+reader+" NOLOGIN NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP ROLE " + reader); err != nil {
			t.Error(err)
		}
	})
	execSQL(admin, "CREATE DATABASE "+quote(name)+" OWNER "+owner+" TEMPLATE template0 ENCODING 'UTF8'")
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + quote(name)); err != nil {
			t.Error(err)
		}
	})
	cfg = cfg.Copy()
	cfg.Database = name
	pool := func(role string) *sql.DB {
		db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
			if role == "" {
				return nil
			}
			_, err := c.Exec(ctx, "SET ROLE "+role)
			return err
		}))
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	migration := pool(owner)
	for _, filename := range migrations {
		content, err := os.ReadFile(panelFixturePath(filename))
		if err != nil {
			t.Fatal(err)
		}
		q := strings.NewReplacer(`:"panel_reader_role"`, reader, `:"workflow_version_reader"`, reader).Replace(string(content))
		execSQL(migration, q)
	}
	return ctx, pool(""), pool(reader)
}

// 企业授权 SQL 仅用于隔离回归，不纳入资源服务的生产迁移。
func panelFixturePath(name string) string {
	switch name {
	case "authorization_service.sql", "authorization_panel_read.sql", "grant_authorization_panel_read.sql":
		return filepath.Join("testdata", name)
	default:
		return filepath.Join("..", "..", "schema", name)
	}
}

func TestPostgresPanelCatalog(t *testing.T) {
	ctx, writer, reader := panelPostgresFixture(t)
	reader.SetMaxOpenConns(1)
	const id = "00000000-1111-2222-3333-444444444444"
	if _, err := writer.ExecContext(ctx, `INSERT INTO cp_catalog.resources
		(tenant_id,id,kind,resource_key,name,owner_ref,group_ref,project_ref) VALUES
		('tenant',$1,'MCP','key1','name','owner','group','project'),
		('other',$1,'MCP','key2','other name','owner','group','project')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, `INSERT INTO cp_catalog.panel_reviewed_resources
		(tenant_id,environment_ref,resource_id,reviewed_revision,reviewed_summary,review_ref,governance_revision) VALUES
		('tenant','test',$1,1,'reviewed testcase','review-1','write-1'),
		('tenant','prod',$1,1,'production summary','review-2','write-2'),
		('other','test',$1,1,'other tenant summary','review-3','write-3')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, `UPDATE cp_catalog.panel_reviewed_resources SET reviewed_revision=2
		WHERE tenant_id='tenant' AND resource_id=$1 AND environment_ref='test'`, id); err == nil {
		t.Fatal("review accepted a future resource revision")
	}
	if _, err := reader.ExecContext(ctx, `SELECT id FROM cp_catalog.resources`); err == nil {
		t.Fatal("reader can inspect canonical table")
	}
	if _, err := reader.ExecContext(ctx, `UPDATE cp_catalog.panel_reviewed_resources SET reviewed_revision=2`); err == nil {
		t.Fatal("reader can write reviewed metadata")
	}
	var count int
	unscoped := func() {
		if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM cp_catalog.panel_catalog_read`).Scan(&count); err != nil || count != 0 {
			t.Fatal("unscoped connection can read rows", count, err)
		}
	}
	unscoped()
	store, err := NewPostgresPanelCatalog(reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tenant, env, project, summary string }{
		{"tenant", "test", "project", "reviewed testcase"}, {"tenant", "prod", "project", "production summary"},
		{"other", "test", "project", "other tenant summary"}, {"tenant", "test", "wrong", ""}, {"tenant", "unknown", "", ""},
	} {
		p := Principal{Tenant: tc.tenant, Environment: tc.env, Project: tc.project}
		rows, err := store.ReadPanelCatalog(ctx, p, []string{id, "not-a-local-uuid"})
		if err != nil {
			t.Fatal(tc, err)
		}
		r, ok := rows[id]
		if (tc.summary != "") != ok || r.ReviewedSummary != tc.summary || (ok && (r.Management.Risk != "MEDIUM" || r.Status != "REGISTERED" || r.Ref.Revision != "1" || r.Project != tc.project)) {
			t.Fatal(tc, rows)
		}
		unscoped()
	}
	f := panelTestSources()
	f.ids = []string{id}
	f.decisions = map[string]PanelDecision{id: {Ref: PanelReadRef{ID: id, Revision: "1"}, ScopeRevision: panelActor.ScopeRevision,
		Discover: true, Consume: "REQUESTABLE", Actions: []string{"resource.access.request"}}}
	compose := func(store PanelCatalogRead) http.Handler {
		a, err := NewPanelAuthority(f, store, f, f)
		if err != nil {
			t.Fatal(err)
		}
		h, err := NewPanelReadHandler(f, a)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := compose(store)
	_, raw := panelCall(t, h, "GET", "/"+id, true, 200, 0)
	if v := raw.(map[string]any); v["description"] != "reviewed testcase" || v["owner_ref"] != nil {
		t.Fatal(v)
	}
	if _, err := writer.ExecContext(ctx, `UPDATE cp_catalog.resources SET name='updated' WHERE tenant_id='tenant' AND id=$1`, id); err != nil {
		t.Fatal(err)
	}
	panelCall(t, h, "GET", "/"+id, true, 503, 503003)
	if _, err := writer.ExecContext(ctx, `UPDATE cp_catalog.panel_reviewed_resources SET reviewed_summary='new reviewed summary', reviewed_revision=2
		WHERE tenant_id='tenant' AND resource_id=$1 AND environment_ref='test'`, id); err != nil {
		t.Fatal(err)
	}
	panelCall(t, h, "GET", "/"+id, true, 503, 503002)
	d := f.decisions[id]
	d.Ref.Revision = "2"
	f.decisions[id] = d
	_, raw = panelCall(t, compose(store), "GET", "/"+id, true, 200, 0)
	if v := raw.(map[string]any); v["description"] != "new reviewed summary" || v["name"] != "updated" {
		t.Fatal(v)
	}
	unscoped()
}
