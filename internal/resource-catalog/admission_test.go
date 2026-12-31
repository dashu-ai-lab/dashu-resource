package resourcecatalog

import (
	"os"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 运行准入用例只核对机制层判定，不充当真实入口回执或正式验收证据。
const (
	// 准入范围，固定取值，口径以正式文档为准
	admissionScope = "tenant-a/prod/lane-a"
	// 准入Rev，固定取值，口径以正式文档为准
	admissionRev = "rev-2"
	// 准入Tool，固定取值，口径以正式文档为准
	admissionTool = "tool.search"
	// 准入Obj，固定取值，口径以正式文档为准
	admissionObj = "doc-1"
)

func runtimeRead() ConditionalRead {
	return ConditionalRead{Audience: runtimeAudience, Engine: engineWorkflow,
		Scope: admissionScope, Revision: admissionRev,
		IdentityValid: true, Authorized: true, AuthorityUp: true,
		DependenciesUp: true, BindingsUp: true, BlocksChecked: true,
		Current: []CatalogItem{{ResourceID: "res-visible"}}}
}

func admissionItem() CatalogItem {
	return CatalogItem{ResourceID: "res-visible", Reference: "mcp://tools",
		Binding: BindingRef{Tenant: testTenant, Environment: testEnv, Lane: "lane-a",
			BindingID: "binding-a", Generation: 1, ResourceVersion: "v1", Digest: "sha256:ref"},
		Dependencies: []LockedDependency{{Version: "v2", Digest: "sha256:dep"}}}
}

func runtimeInvocation() Invocation {
	return Invocation{ResourceVersion: "v1", ToolName: admissionTool,
		ToolKeys: []string{admissionTool}, ResolvedObjects: []string{admissionObj},
		Subject: "user-a", Object: admissionObj, Scope: admissionScope,
		Binding: admissionItem().Binding, SchemaValid: true, AuthorityUp: true}
}

func runtimeFact() SourceFact {
	return SourceFact{Kind: "MCP", EndpointTrusted: true, ArtifactDigestMatch: true,
		DefinitionMatch: true, SourceObjectMatch: true,
		RecognizesBinding: true, RecognizesResource: true, RecognizesSubject: true,
		CanProve: true}
}

func TestRuntimeAudienceAndEngineIsolation(t *testing.T) {
	cases := []struct {
		name, audience string
		want           specconst.Code
	}{
		{"管理受众", managementAudience, specconst.Forbidden},
		{"任务委托受众", taskDelegationAudience, specconst.Forbidden},
		{"公开控制面受众", "public-control-plane", specconst.Forbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertCode(t, RuntimeAudience(tc.audience), tc.want)
		})
	}
	t.Run("独立运行受众", func(t *testing.T) {
		if err := RuntimeAudience(runtimeAudience); err != nil {
			t.Fatal(err)
		}
		if runtimeCatalogPath != "/catalog" {
			t.Fatal("运行目录被加了私有前缀")
		}
	})
	t.Run("引擎不共享 ETag", func(t *testing.T) {
		workflow := ScopedETag(engineWorkflow, admissionScope, admissionRev)
		dify := ScopedETag(engineDify, admissionScope, admissionRev)
		harness := ScopedETag(engineHarness, admissionScope, admissionRev)
		if workflow == dify || workflow == harness || harness == dify {
			t.Fatal("目标引擎互为别名或共用 ETag")
		}
	})
	t.Run("绑定缺失不回退默认泳道", func(t *testing.T) {
		bindings := map[string]string{engineWorkflow + businessSeparator + "lane-a": "binding-a"}
		got, err := EngineBinding(engineWorkflow, "lane-a", bindings)
		if err != nil || got != "binding-a" {
			t.Fatalf("精确选路失败: %q err=%v", got, err)
		}
		_, err = EngineBinding(engineWorkflow, defaultLane, bindings)
		assertCode(t, err, specconst.NotFound)
		assertCode(t, EngineBindingError("UNKNOWN", defaultLane, bindings), specconst.Invalid)
	})
}

// EngineBindingError 把返回两个值的绑定查证转成可表驱动断言的单个错误。
func EngineBindingError(engine, lane string, bindings map[string]string) error {
	_, err := EngineBinding(engine, lane, bindings)
	return err
}

func TestConditionalReadReverifiesBeforeETag(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ConditionalRead)
		want   specconst.Code
	}{
		{"权威不可用", func(in *ConditionalRead) { in.AuthorityUp = false }, specconst.PolicyDown},
		{"管理受众", func(in *ConditionalRead) { in.Audience = managementAudience }, specconst.Forbidden},
		{"未知引擎", func(in *ConditionalRead) { in.Engine = "UNKNOWN" }, specconst.Invalid},
		{"身份不可核验", func(in *ConditionalRead) { in.IdentityValid = false }, specconst.Unauthorized},
		{"目录权限撤回", func(in *ConditionalRead) { in.Authorized = false }, specconst.Forbidden},
		{"依赖不可用", func(in *ConditionalRead) { in.DependenciesUp = false }, specconst.DependencyDown},
		{"绑定不可用", func(in *ConditionalRead) { in.BindingsUp = false }, specconst.DependencyDown},
		{"阻断未核对", func(in *ConditionalRead) { in.BlocksChecked = false }, specconst.DependencyDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := runtimeRead()
			in.IfNoneMatch = ScopedETag(engineWorkflow, admissionScope, admissionRev)
			tc.mutate(&in)
			_, err := VerifyConditionalRead(in)
			assertCode(t, err, tc.want)
		})
	}
	t.Run("撤项返回完整新快照", func(t *testing.T) {
		in := runtimeRead()
		in.ItemRevoked = true
		in.IfNoneMatch = ScopedETag(engineWorkflow, admissionScope, "rev-1")
		out, err := VerifyConditionalRead(in)
		if err != nil || out.NotModified || !out.ReplaceRequired || len(out.Snapshot) != 1 {
			t.Fatalf("撤项被 304 兜底: %+v err=%v", out, err)
		}
	})
	t.Run("强 ETag 命中返回无正文", func(t *testing.T) {
		in := runtimeRead()
		in.IfNoneMatch = ScopedETag(engineWorkflow, admissionScope, admissionRev)
		out, err := VerifyConditionalRead(in)
		if err != nil || !out.NotModified || len(out.Snapshot) != 0 {
			t.Fatalf("304 带了正文: %+v err=%v", out, err)
		}
	})
}

func TestSameRoutingViewAndConsumptionEligibility(t *testing.T) {
	first := RoutingSnapshot{SnapshotID: "snap-a", Generation: 1,
		GateRevision: "gate-1", Items: []CatalogItem{admissionItem()}}
	cases := []struct {
		name   string
		mutate func(*RoutingSnapshot)
	}{
		{"代次变化", func(s *RoutingSnapshot) { s.Generation++ }},
		{"门禁修订变化", func(s *RoutingSnapshot) { s.GateRevision = "gate-2" }},
		{"选路快照标识变化", func(s *RoutingSnapshot) { s.SnapshotID = "snap-b" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			second := first
			tc.mutate(&second)
			assertCode(t, SameRoutingView(first, second), specconst.DependencyDown)
		})
	}
	t.Run("同一权威视图一致", func(t *testing.T) {
		if err := SameRoutingView(first, first); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("引用不替代当前消费资格", func(t *testing.T) {
		item := CatalogItem{ResourceID: "res-visible", Reference: "mcp://tools"}
		if ConsumptionEligible(item, testTenant, testEnv, true, true) ||
			ReferenceGrantsEligibility() {
			t.Fatal("resource.reference 被当作环境内当前消费资格")
		}
		if !ConsumptionEligible(admissionItem(), testTenant, testEnv, true, true) {
			t.Fatal("确切绑定引用被误拒")
		}
		if ConsumptionEligible(admissionItem(), "tenant-b", testEnv, true, true) ||
			ConsumptionEligible(admissionItem(), testTenant, testEnv, false, true) ||
			ConsumptionEligible(admissionItem(), testTenant, testEnv, true, false) {
			t.Fatal("错租户、未授权或依赖不精确仍获准消费")
		}
	})
}

func TestInvocationVerifiesEveryCall(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Invocation)
		want   specconst.Code
	}{
		{"未授权工具", func(in *Invocation) { in.ToolName = "tool.other" }, specconst.Forbidden},
		{"对象越界", func(in *Invocation) { in.Object = "doc-2" }, specconst.Invalid},
		{"参数不唯一", func(in *Invocation) {
			in.ResolvedObjects = []string{admissionObj, "doc-2"}
		}, specconst.Invalid},
		{"Schema 校验失败", func(in *Invocation) { in.SchemaValid = false }, specconst.InvalidFormat},
		{"非确切版本", func(in *Invocation) { in.ResourceVersion = mutableTagLatest },
			specconst.InvalidFormat},
		{"目录过滤绕过", func(in *Invocation) { in.DirectoryFilteredOnly = true },
			specconst.Forbidden},
		{"共享 App Key 绕过", func(in *Invocation) { in.SharedAppKey = true },
			specconst.Forbidden},
		{"权限权威不可用", func(in *Invocation) { in.AuthorityUp = false }, specconst.PolicyDown},
		{"当前阻断", func(in *Invocation) { in.Blocked = true }, specconst.Forbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := runtimeInvocation()
			tc.mutate(&in)
			assertCode(t, VerifyInvocation(in), tc.want)
		})
	}
	t.Run("正向许可不缓存", func(t *testing.T) {
		in := runtimeInvocation()
		if err := VerifyInvocation(in); err != nil {
			t.Fatal(err)
		}
		in.Blocked = true
		assertCode(t, VerifyInvocation(in), specconst.Forbidden)
	})
}

func TestSourceFactReadOnlyAndDirectGate(t *testing.T) {
	cases := []struct {
		name, wantMode string
		mutate         func(*SourceFact)
		wantErr        bool
	}{
		{"端点未核准", sourceClosed, func(f *SourceFact) { f.EndpointTrusted = false }, true},
		{"制品摘要不符", sourceClosed, func(f *SourceFact) { f.ArtifactDigestMatch = false }, true},
		{"流程定义不符", sourceClosed, func(f *SourceFact) { f.DefinitionMatch = false }, true},
		{"源对象不符", sourceClosed, func(f *SourceFact) { f.SourceObjectMatch = false }, true},
		{"源端只认员工身份", sourceManaged, func(f *SourceFact) { f.EmployeeIdentityOnly = true }, false},
		{"不识别绑定", sourceManaged, func(f *SourceFact) { f.RecognizesBinding = false }, false},
		{"无法给出阻断证据", sourceClosed, func(f *SourceFact) { f.CanProve = false }, true},
		{"可证明且可强制", sourceDirect, func(f *SourceFact) {}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fact := runtimeFact()
			tc.mutate(&fact)
			decision, err := VerifySourceFact(fact)
			if tc.wantErr {
				assertCode(t, err, specconst.DependencyDown)
				if decision.Blocker != acceptanceBlocker {
					t.Fatal("未登记验收线阻塞")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if decision.Mode != tc.wantMode {
				t.Fatalf("处置模式不符: got=%s want=%s", decision.Mode, tc.wantMode)
			}
		})
	}
	t.Run("宿主不代理消费动作", func(t *testing.T) {
		for _, action := range []string{proxyArtifact, modelInfer, knowledgeRead} {
			assertCode(t, VerifyNoProxy(action), specconst.Forbidden)
		}
		if err := VerifyNoProxy("read-only-check"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAdmissionPriorityAndOldLockedTask(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*AdmissionState)
		want    specconst.Code
		wantNil bool
	}{
		{"停用", func(s *AdmissionState) { s.Blocked = true }, specconst.Forbidden, false},
		{"封禁", func(s *AdmissionState) { s.Banned = true }, specconst.Forbidden, false},
		{"员工撤权", func(s *AdmissionState) { s.Revoked = true }, specconst.Forbidden, false},
		{"阻断后旧目录", func(s *AdmissionState) {
			s.Blocked, s.OldCatalog = true, true
		}, specconst.Forbidden, false},
		{"阻断后旧解析结果", func(s *AdmissionState) {
			s.Blocked, s.OldResolution = true, true
		}, specconst.Forbidden, false},
		{"阻断后旧凭据", func(s *AdmissionState) {
			s.Blocked, s.OldCredential = true, true
		}, specconst.Forbidden, false},
		{"阻断后重试", func(s *AdmissionState) {
			s.Blocked, s.Retry = true, true
		}, specconst.Forbidden, false},
		{"阻断后恢复", func(s *AdmissionState) {
			s.Blocked, s.Recovery = true, true
		}, specconst.Forbidden, false},
		{"权威不可用", func(s *AdmissionState) {
			s.AuthorityUp = false
		}, specconst.PolicyDown, false},
		{"无阻断时旧事实不单独误拒", func(s *AdmissionState) {
			s.OldCatalog = true
		}, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := AdmissionState{AuthorityUp: true}
			tc.mutate(&state)
			err := AdmissionPriority(state)
			if tc.wantNil {
				if err != nil {
					t.Fatalf("无阻断时误拒: %v", err)
				}
				return
			}
			assertCode(t, err, tc.want)
		})
	}
	t.Run("旧代次任务逐次判定", func(t *testing.T) {
		if err := AdmissionPriority(AdmissionState{AuthorityUp: true}); err != nil {
			t.Fatal(err)
		}
		if !OldLockedTaskAllowed(true, true, true) {
			t.Fatal("满足条件的旧代次任务被误拒")
		}
		if OldLockedTaskAllowed(false, true, true) ||
			OldLockedTaskAllowed(true, false, true) ||
			OldLockedTaskAllowed(true, true, false) {
			t.Fatal("旧版本仍被静默升级或换泳道")
		}
	})
}

func TestEvidenceGradeAndRedactedLogs(t *testing.T) {
	t.Run("证据等级误标被拒", func(t *testing.T) {
		for _, basis := range []string{basisManagementReadback, basisCandidateProbe,
			basisSimulatedReceipt} {
			assertCode(t, EvidenceGrade(basis, EvidenceFormalAcceptance), specconst.Conflict)
			assertCode(t, EvidenceGrade(basis, EvidenceRealComponent), specconst.Conflict)
			if err := EvidenceGrade(basis, EvidenceSimulation); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("四级证据枚举齐全", func(t *testing.T) {
		grades := []string{EvidenceSimulation, EvidenceRealComponent,
			EvidenceIsolatedE2E, EvidenceFormalAcceptance}
		seen := make(map[string]bool)
		for _, grade := range grades {
			if grade == "" || seen[grade] {
				t.Fatalf("证据等级缺失或重复: %v", grades)
			}
			seen[grade] = true
		}
	})
	t.Run("旧凭据直达登记为验收线阻塞", func(t *testing.T) {
		body, err := os.ReadFile(acceptanceBlockerDocument)
		if err != nil {
			t.Fatal(err)
		}
		name, status := AcceptanceBlocker()
		if !strings.Contains(string(body), name) ||
			!strings.Contains(string(body), "验收线阻塞") || status != blockerStatus {
			t.Fatal("验收线阻塞未登记或台账状态被提级")
		}
	})
	t.Run("技术 Trace 与业务审计分开且脱敏", func(t *testing.T) {
		trace, audit := PartitionLog(map[string]string{
			"authorization": "Bearer secret", "secret_ref": "vault://mcp",
			"probe_credential": "probe", "plaintext": "raw",
			"audit.action": "reject", "request_id": "req-1",
		})
		for key := range sensitiveKeys {
			if _, inTrace := trace[key]; inTrace {
				t.Fatalf("敏感键进入技术 Trace: %s", key)
			}
			if _, inAudit := audit[key]; inAudit {
				t.Fatalf("敏感键进入业务审计: %s", key)
			}
		}
		if audit["audit.action"] != "reject" || trace["request_id"] != "req-1" ||
			trace["operation"] == audit["operation"] {
			t.Fatal("技术 Trace 与业务审计未分开")
		}
	})
}
