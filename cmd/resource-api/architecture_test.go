package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goSources 只读盘点本仓手写 Go 源码，供分层与边界断言使用。
func goSources(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		out[path] = string(body)
		return nil
	})
	if err != nil {
		t.Fatalf("盘点源码失败: %v", err)
	}
	return out
}

func TestArchitectureRedLines(t *testing.T) {
	// 表驱动核对反向依赖、自身 HTTP、独立监听、跨库 SQL 与运行时打桩五类红线。
	root := filepath.Join("..", "..")
	internal := goSources(t, filepath.Join(root, "internal"))
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"领域不导入组合根与仓储", func(t *testing.T) {
			for path, body := range internal {
				if strings.Contains(body, `"github.com/dashu-ai-lab/dashu-resource/cmd/`) {
					t.Fatalf("%s 反向依赖组合根", path)
				}
			}
		}},
		{"组内不启动监听或注册服务发现", func(t *testing.T) {
			for path, body := range internal {
				if strings.Contains(body, "ListenAndServe") || strings.Contains(body, "nacos") {
					t.Fatalf("%s 出现第二监听或服务发现注册", path)
				}
			}
		}},
		{"传输层不持有数据库连接", func(t *testing.T) {
			for path, body := range internal {
				if strings.HasPrefix(path, filepath.Join(root, "internal", "platform", "contract")) &&
					strings.Contains(body, "database/sql") {
					t.Fatalf("%s 把数据库连接传入公共线规", path)
				}
			}
		}},
		{"两库 SQL 不跨域且表数只读对齐", func(t *testing.T) {
			counts := map[string]int{"cp_catalog": 4, "cp_delivery": 5}
			for name, want := range counts {
				body, err := os.ReadFile(filepath.Join(root, "database", name, "schema.sql"))
				if err != nil {
					t.Fatal(err)
				}
				other := "cp_delivery"
				if name == other {
					other = "cp_catalog"
				}
				if strings.Contains(strings.ToLower(string(body)), other+".") {
					t.Fatalf("%s 基线出现另一逻辑库对象", name)
				}
				if got := strings.Count(string(body), "CREATE TABLE "+name+"."); got != want {
					t.Fatalf("%s 表数不符: got=%d want=%d", name, got, want)
				}
			}
		}},
		{"历史存量已收敛为唯一带码设施", func(t *testing.T) {
			for path, body := range internal {
				if strings.Contains(path, "workflow-publication") && strings.HasSuffix(path, ".go") &&
					!strings.HasSuffix(path, "_test.go") && strings.Contains(body, "errors.New(") {
					t.Fatalf("%s 仍有裸错误构造", path)
				}
			}
			catalog, err := os.ReadFile(filepath.Join(root, "internal", "resource-catalog", "catalog.go"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(catalog), "internal/platform/specconst") ||
				strings.Contains(string(catalog), "var errorText") {
				t.Fatal("资源目录仍维护第二套码表")
			}
		}},
		{"禁用运行时打桩与跨 module 错误包", func(t *testing.T) {
			for path, body := range internal {
				// 字面量拆分以免检查脚本把断言自身误判为违规代码。
				forbiddenStubs := "go" + "monkey"
				forbiddenImport := "dashu" + "-" + "identity/internal/platform/specconst"
				if strings.Contains(body, forbiddenStubs) || strings.Contains(body, forbiddenImport) {
					t.Fatalf("%s 违反依赖替换或错误设施边界", path)
				}
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestHostKeepsIndependentDatabases(t *testing.T) {
	// 表驱动核对两库连接池独立与最小权限角色围栏分离。
	catalogDB, err := sql.Open(pgxDriver, "catalog-dsn")
	if err != nil {
		t.Fatal(err)
	}
	defer catalogDB.Close()
	deliveryDB, err := sql.Open(pgxDriver, "delivery-dsn")
	if err != nil {
		t.Fatal(err)
	}
	defer deliveryDB.Close()
	host, err := newHost(completeConfig(), DomainHandlers{}, catalogDB, deliveryDB)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		check func() bool
	}{
		{"连接池独立", func() bool {
			return host.catalogDB != host.deliveryDB && host.catalogDB != nil && host.deliveryDB != nil
		}},
		{"角色围栏分离", func() bool {
			return completeConfig().CatalogRole != completeConfig().DeliveryRole
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.check() {
				t.Fatal("两库独立归属断言失败")
			}
		})
	}
}
