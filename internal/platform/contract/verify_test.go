package contract

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

func trusted() TrustedIdentity {
	return TrustedIdentity{Tenant: "tenant-a", Environment: "test",
		Subject: "alice", Audience: "resource-catalog-management", Action: "resource.read"}
}

func TestTrustedContextRejectsSelfReportedIdentity(t *testing.T) {
	// 表驱动覆盖自报受众／租户、受众动作不匹配、委托头互用与运行受众治理委托。
	cases := []struct {
		name, header, value string
		identity            TrustedIdentity
		audience, action    string
		want                specconst.Code
	}{
		{"自报受众", headerAudience, "runtime", trusted(), "resource-catalog-management", "resource.read",
			specconst.Forbidden},
		{"自报租户", headerTenant, "tenant-b", trusted(), "resource-catalog-management", "resource.read",
			specconst.Forbidden},
		{"受众不匹配", "", "", trusted(), "resource-catalog-runtime", "resource.read", specconst.Forbidden},
		{"动作不匹配", "", "", trusted(), "resource-catalog-management", "PUBLISH", specconst.Forbidden},
		{"PUBLISH 用任务委托", headerTaskDeleg, "delegation",
			TrustedIdentity{Tenant: "tenant-a", Environment: "test", Subject: "alice",
				Audience: "resource-catalog-management", Action: actionPublish},
			"resource-catalog-management", actionPublish, specconst.Forbidden},
		{"运行受众用治理委托", headerDelegation, "delegation",
			TrustedIdentity{Tenant: "tenant-a", Environment: "test", Subject: "alice",
				Audience: audienceRuntime, Action: "runtime.read"},
			audienceRuntime, "runtime.read", specconst.Forbidden},
		{"可信上下文通过", "", "", trusted(), "resource-catalog-management", "resource.read", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/internal/v1/resources", nil)
			if tc.header != "" {
				r.Header.Set(tc.header, tc.value)
			}
			err := VerifyTrustedContext(r, tc.identity, tc.audience, tc.action)
			if tc.want == 0 {
				if err != nil {
					t.Fatalf("可信上下文被拒: %v", err)
				}
				return
			}
			if specconst.CodeOf(err) != tc.want {
				t.Fatalf("拒绝码不符: got=%d want=%d", specconst.CodeOf(err), tc.want)
			}
		})
	}
}

func TestIdempotencyAndConditionHeaders(t *testing.T) {
	// 表驱动覆盖键值域、强 ETag、条件头互斥与缺失必填头。
	cases := []struct {
		name, header, value, want string
		code                      specconst.Code
	}{
		{"合法原键", headerIdempotency, "key-0123456789abcdef", headerIdempotency, 0},
		{"过短原键", headerIdempotency, "short", headerIdempotency, specconst.InvalidFormat},
		{"非 ASCII 原键", headerIdempotency, "键值键值键值键值键值",
			headerIdempotency, specconst.InvalidFormat},
		{"强 ETag", headerIfMatch, `"revision-1"`, headerIfMatch, 0},
		{"弱 ETag", headerIfMatch, `W/"revision-1"`, headerIfMatch, specconst.Invalid},
		{"条件头混用", headerIfMatch, `"revision-1"`, headerGovernance, specconst.Invalid},
		{"缺必填头", "", "", headerIfMatch, specconst.Missing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/internal/v1/resources", nil)
			if tc.header != "" {
				r.Header.Set(tc.header, tc.value)
			}
			if tc.name == "条件头混用" {
				r.Header.Set(headerGovernance, "revision-1")
			}
			var err error
			if tc.want == headerIdempotency {
				_, err = IdempotencyKey(r)
			} else {
				_, err = ConditionHeaders(r, tc.want)
			}
			if tc.code == 0 {
				if err != nil {
					t.Fatalf("合法线规被拒: %v", err)
				}
				return
			}
			if specconst.CodeOf(err) != tc.code {
				t.Fatalf("拒绝码不符: got=%d want=%d", specconst.CodeOf(err), tc.code)
			}
		})
	}
}

func TestStrictDecodeAndPathShape(t *testing.T) {
	// 表驱动覆盖未知字段、重复键、尾随内容、超长报文与路径变体。
	cases := []struct {
		name, body, path string
		code             specconst.Code
	}{
		{"合法对象", `{"kind":"MCP"}`, "/internal/v1/resources", 0},
		{"未知字段", `{"kind":"MCP","extra":1}`, "/internal/v1/resources", specconst.InvalidFormat},
		{"重复键", `{"kind":"MCP","kind":"CODE"}`, "/internal/v1/resources", specconst.InvalidFormat},
		{"尾随内容", `{"kind":"MCP"}{}`, "/internal/v1/resources", specconst.InvalidFormat},
		{"超长报文", `{"kind":"` + strings.Repeat("a", maxPayloadBytes) + `"}`,
			"/internal/v1/resources", specconst.InvalidFormat},
		{"尾斜杠", "", "/internal/v1/resources/", specconst.NotFound},
		{"重复编码", "", "/internal/v1/resources/%25", specconst.NotFound},
		{"大小写变体", "", "/internal/v1/Resources", specconst.NotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			var out struct {
				Kind string `json:"kind"`
			}
			var err error
			if tc.body == "" {
				err = PathShape(r)
			} else {
				err = StrictDecode(r, &out)
			}
			if tc.code == 0 {
				if err != nil {
					t.Fatalf("合法请求被拒: %v", err)
				}
				return
			}
			if specconst.CodeOf(err) != tc.code {
				t.Fatalf("拒绝码不符: got=%d want=%d", specconst.CodeOf(err), tc.code)
			}
		})
	}
}

func TestRuntimeIsolationAndDependencyGrading(t *testing.T) {
	// 表驱动覆盖运行受众与管理目录隔离、诊断精确验权与依赖错误分级。
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"管理受众不是运行受众", func(t *testing.T) {
			if trusted().Audience == audienceRuntime {
				t.Fatal("管理受众与运行受众混用")
			}
		}},
		{"诊断跨模块被拒", func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/internal/v1/diagnostic-links?domain=delivery", nil)
			if specconst.CodeOf(DiagnosticDomain(r, DomainCatalog)) != specconst.Forbidden {
				t.Fatal("诊断入口跨逻辑模块验权通过")
			}
		}},
		{"依赖分级", func(t *testing.T) {
			grades := []struct {
				kind string
				want specconst.Code
			}{
				{"database", specconst.DatabaseDown}, {"policy", specconst.PolicyDown},
				{"capacity", specconst.CapacityDown}, {"upstream-timeout", specconst.UpstreamTimeout},
				{"unknown", specconst.DependencyDown},
			}
			for _, g := range grades {
				if got := specconst.CodeOf(DependencyFailure(g.kind)); got != g.want {
					t.Fatalf("%s 分级不符: %d", g.kind, got)
				}
			}
		}},
		{"状态与码前三位一致", func(t *testing.T) {
			if !SyncStatusMatchesCode(503, specconst.DependencyDown) ||
				SyncStatusMatchesCode(500, specconst.DependencyDown) {
				t.Fatal("同步错误状态映射不符")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}
