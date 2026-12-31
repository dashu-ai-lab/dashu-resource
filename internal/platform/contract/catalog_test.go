package contract

import (
	"strings"
	"testing"
)

func TestHostCatalogCounts(t *testing.T) {
	// 表驱动核对 §2 的 40 项、29 项可核、11 项候选与 §4 的 26 项公开投影。
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"宿主操作", len(Operations()), hostOperationCount},
		{"可注册操作", len(Registered()), coreOperationCount},
		{"候选", len(Candidates()), candidateCount},
		{"公开投影", len(PublicMappings()), publicMappingCount},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("%s 数量不符: got=%d want=%d", tc.name, tc.got, tc.want)
			}
		})
	}
}

func TestCandidateAndLegacyIsolation(t *testing.T) {
	// 表驱动核对候选隔离、旧别名排除与诊断分域三类红线。
	registered := make(map[string]bool)
	for _, op := range Registered() {
		registered[op.Method+" "+op.Path] = true
	}
	checks := []struct {
		name  string
		check func(*testing.T)
	}{
		{"候选未注册", func(t *testing.T) {
			for _, op := range Candidates() {
				if registered[op.Method+" "+op.Path] {
					t.Fatalf("候选被注册: %s %s", op.Method, op.Path)
				}
			}
		}},
		{"旧别名未迁入", func(t *testing.T) {
			for _, op := range append(Operations(), PublicMappings()...) {
				if strings.Contains(op.Path, "/bindings") && !allowedBindingPath(op.Path) {
					t.Fatalf("旧 /bindings 别名迁入: %s", op.Path)
				}
			}
		}},
		{"诊断单独分域", func(t *testing.T) {
			if Diagnostic().Domain != domainDiagnostic {
				t.Fatal("诊断入口未按逻辑模块精确分域")
			}
		}},
	}
	for _, tc := range checks {
		t.Run(tc.name, tc.check)
	}
}

// allowedBindingPath 只放行主分册登记的目标路径，不认旧 /bindings 别名。
func allowedBindingPath(path string) bool {
	return strings.HasPrefix(path, internalPrefix+"/delivery-bindings") ||
		strings.HasPrefix(path, "/api/v2/delivery-bindings")
}
