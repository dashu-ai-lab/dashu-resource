package resourcecatalog

import (
	"sync"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 以下用例只核对机制层不变量，证据等级为「模拟」，不作真实联验或放行结论。
const (
	// 测试租户，固定取值，口径以正式文档为准
	testTenant = "tenant-a"
	// 测试Env，固定取值，口径以正式文档为准
	testEnv = "prod"
	// 测试调用方，固定取值，口径以正式文档为准
	testClient = "control-panel"
	// 测试键，固定取值，口径以正式文档为准
	testKey = "key-alpha"
	// 测试摘要，固定取值，口径以正式文档为准
	testDigest = "sha256:content"
)

func validReference() TechnicalReference {
	return TechnicalReference{Kind: "MCP", Reference: "mcp://tools", Version: "v1",
		Digest: "sha256:ref", HostScope: "HARNESS", SecretRef: "vault://mcp"}
}

func validCommand() RegistrationCommand {
	return RegistrationCommand{Key: testKey, Kind: "MCP", Name: "alpha", OwnerRef: "owner-a",
		Tenant: testTenant, Environment: testEnv, Client: testClient,
		Reference: validReference(), Fingerprint: command.Fingerprint("alpha")}
}

func sealKey() command.Key {
	return command.Key{Tenant: testTenant, Environment: testEnv, Client: testClient,
		Operation: operationSeal, Key: testKey}
}

func assertCode(t *testing.T, err error, want specconst.Code) {
	t.Helper()
	if err == nil || specconst.CodeOf(err) != want {
		t.Fatalf("拒绝码不符: got=%v want=%d", err, want)
	}
}

func assertNoStep(t *testing.T, steps []string) {
	t.Helper()
	for _, forbidden := range []string{stepSeal, stepPreview, stepSubmit, stepPublish} {
		for _, step := range steps {
			if step == forbidden {
				t.Fatalf("登记后出现后续写步骤: %s", step)
			}
		}
	}
}

func TestRegistrationOnlyCreatesResourceAndDraft(t *testing.T) {
	r := NewRegistry()
	cases := []struct {
		name string
		run  func(*testing.T)
	}{
		{"首次登记只到资源详情", func(t *testing.T) {
			location, err := r.Register(validCommand())
			if err != nil || location != resourcesPath+resourceIDPrefix+testKey {
				t.Fatalf("登记回执不符: location=%q err=%v", location, err)
			}
			steps := r.Steps()
			if len(steps) != 1 || steps[0] != stepCreateResource {
				t.Fatalf("登记不止一次原子写: %v", steps)
			}
			assertNoStep(t, steps)
		}},
		{"同键同参读原回执", func(t *testing.T) {
			location, err := r.Register(validCommand())
			if err != nil || location != resourcesPath+resourceIDPrefix+testKey {
				t.Fatalf("重放回执不符: location=%q err=%v", location, err)
			}
			steps := r.Steps()
			if len(steps) != 2 || steps[1] != stepReplayReceipt {
				t.Fatalf("重放新建了第二份初稿: %v", steps)
			}
		}},
		{"同键异参拒绝", func(t *testing.T) {
			cmd := validCommand()
			cmd.Fingerprint = command.Fingerprint("other")
			_, err := r.Register(cmd)
			assertCode(t, err, specconst.ReplayClash)
		}},
		{"不同键撞同一业务标识拒绝", func(t *testing.T) {
			cmd := validCommand()
			cmd.Key = "key-beta"
			cmd.Fingerprint = command.Fingerprint("beta")
			_, err := r.Register(cmd)
			assertCode(t, err, specconst.Conflict)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

func TestSealRequiresStrongMatchAndApproval(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Register(validCommand()); err != nil {
		t.Fatal(err)
	}
	id, version := resourceIDPrefix+testKey, versionIDPrefix+testKey
	dep := LockedDependency{Version: "v2", Digest: "sha256:dep"}
	seal := func(match, digest, approval string, deps []LockedDependency) error {
		return r.Seal(sealKey(), id, version, match, digest, approval, deps)
	}
	cases := []struct {
		name string
		run  func(*testing.T)
	}{
		{"陈旧修订拒绝", func(t *testing.T) {
			assertCode(t, seal(`"stale"`, testDigest, "approval-a", []LockedDependency{dep}),
				specconst.StaleETag)
		}},
		{"缺摘要或审批引用拒绝", func(t *testing.T) {
			assertCode(t, seal(draftETag, testDigest, "", nil), specconst.Conflict)
			assertCode(t, seal(draftETag, "", "approval-a", nil), specconst.Conflict)
		}},
		{"可变依赖版本拒绝", func(t *testing.T) {
			bad := LockedDependency{Version: mutableTagLatest, Digest: "sha256:dep"}
			assertCode(t, seal(draftETag, testDigest, "approval-a", []LockedDependency{bad}),
				specconst.Invalid)
		}},
		{"成功封存且按原命令查证", func(t *testing.T) {
			if err := seal(draftETag, testDigest, "approval-a", []LockedDependency{dep}); err != nil {
				t.Fatal(err)
			}
			if !r.Sealed(version) || !r.QuerySeal(sealKey(), version) {
				t.Fatal("封存事实未按原命令确证")
			}
		}},
		{"已封存不重封", func(t *testing.T) {
			assertCode(t, seal(draftETag, testDigest, "approval-a", nil), specconst.Conflict)
		}},
		{"未知封存命令不进入预览", func(t *testing.T) {
			unknown := sealKey()
			unknown.Key = "key-unknown"
			if r.QuerySeal(unknown, version) || PreviewAllowed(false, true, true, true) {
				t.Fatal("未知结果被补造成封存或预览许可")
			}
		}},
		{"并发竞争只有一次成功", func(t *testing.T) {
			other := NewRegistry()
			if _, err := other.Register(validCommand()); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			results := make([]error, 2)
			for i := range results {
				wg.Add(1)
				go func(index int) {
					defer wg.Done()
					results[index] = other.Seal(sealKey(), id, version, draftETag,
						testDigest, "approval-a", nil)
				}(i)
			}
			wg.Wait()
			ok := 0
			for _, err := range results {
				if err == nil {
					ok++
				} else {
					assertCode(t, err, specconst.Conflict)
				}
			}
			if ok != 1 {
				t.Fatalf("并发封存成功次数不符: %d", ok)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

func TestTechnicalReferenceIsImmutable(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TechnicalReference)
	}{
		{"可变标签 latest", func(ref *TechnicalReference) { ref.Version = mutableTagLatest }},
		{"波浪号可变标签", func(ref *TechnicalReference) { ref.Version = "~v1" }},
		{"WORKER 不开放登记", func(ref *TechnicalReference) { ref.Kind = workerKind }},
		{"密钥原文入库", func(ref *TechnicalReference) { ref.SecretPlaintext = "plain-secret" }},
		{"制品复制入库", func(ref *TechnicalReference) { ref.ArtifactCopy = "bytes" }},
		{"缺适用宿主范围", func(ref *TechnicalReference) { ref.HostScope = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := validReference()
			tc.mutate(&ref)
			assertCode(t, VerifyTechnicalReference(ref), specconst.Invalid)
		})
	}
	t.Run("九类核准资源", func(t *testing.T) {
		for kind := range technicalKinds {
			ref := validReference()
			ref.Kind = kind
			if err := VerifyTechnicalReference(ref); err != nil {
				t.Fatalf("%s 被误拒: %v", kind, err)
			}
		}
	})
	t.Run("新提交只登记关系", func(t *testing.T) {
		r := NewRegistry()
		if _, err := r.Register(validCommand()); err != nil {
			t.Fatal(err)
		}
		outcome, err := r.RecordCodeCommit(resourceIDPrefix+testKey, "commit-abc")
		if err != nil || outcome.Relation != codeRelation {
			t.Fatalf("关系登记失败: %+v err=%v", outcome, err)
		}
		if outcome.Republished || outcome.PointerChanged || outcome.RepositoryChanged {
			t.Fatal("CODE 提交触发了跨域副作用")
		}
		steps := r.Steps()
		if len(steps) != 2 || steps[1] != stepRecordRelation {
			t.Fatalf("出现多余写步骤: %v", steps)
		}
		if r.Sealed(versionIDPrefix + testKey) {
			t.Fatal("CODE 提交改写了版本状态")
		}
	})
}

func TestOwnerSetGovernance(t *testing.T) {
	current := OwnerSet{Owners: []string{"owner-a", "owner-b"}, OwnerRef: "owner-a",
		Revision: "rev-1"}
	cases := []struct {
		name string
		run  func(*testing.T)
	}{
		{"陈旧治理修订拒绝", func(t *testing.T) {
			_, _, err := ApplyOwnerChange(current, "rev-stale", nil, nil, "")
			assertCode(t, err, specconst.StaleETag)
		}},
		{"空集合拒绝", func(t *testing.T) {
			_, _, err := ApplyOwnerChange(current, "rev-1", nil,
				[]string{"owner-a", "owner-b"}, "")
			assertCode(t, err, specconst.Invalid)
		}},
		{"移除单值负责人无替代者拒绝", func(t *testing.T) {
			_, _, err := ApplyOwnerChange(current, "rev-1", nil, []string{"owner-a"}, "")
			assertCode(t, err, specconst.Invalid)
		}},
		{"有效增删留痕且保留单值契约", func(t *testing.T) {
			next, trace, err := ApplyOwnerChange(current, "rev-1",
				[]string{"owner-c"}, []string{"owner-a"}, "owner-c")
			if err != nil || next.Revision != nextRevision || next.OwnerRef != "owner-c" {
				t.Fatalf("集合变更不符: %+v err=%v", next, err)
			}
			if trace.CommandID != stepOwnerChange || len(trace.Added) != 1 ||
				len(trace.Removed) != 1 || trace.Revision != nextRevision {
				t.Fatalf("治理修订留痕缺失: %+v", trace)
			}
		}},
		{"集合关系不授予审批权限", func(t *testing.T) {
			if ApprovalAllowed(current, false, false) || ApprovalAllowed(current, true, true) {
				t.Fatal("集合关系或异常缺位被当作审批许可")
			}
			if !ApprovalAllowed(current, true, false) {
				t.Fatal("有独立授权的正常集合被误拒")
			}
		}},
		{"集合入口默认关闭", func(t *testing.T) {
			if CandidatePoints()[candidateOwnersPath] {
				t.Fatal("负责人集合候选入口被启用")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

func TestFilteredDirectoryAndTransfers(t *testing.T) {
	entries := []DirectoryEntry{
		{ResourceID: "res-visible", Tenant: testTenant, Environment: testEnv,
			Location: resourcesPath + "res-visible", Receipt: "receipt-visible"},
		{ResourceID: "res-hidden", Tenant: testTenant, Environment: testEnv,
			Location: resourcesPath + "res-hidden", Receipt: "receipt-hidden", Blocked: true},
	}
	cases := []struct {
		name, tenant, env string
		revoked, blocked  bool
	}{
		{"错租户", "tenant-b", testEnv, false, false},
		{"错环境", testTenant, "stage", false, false},
		{"已撤权", testTenant, testEnv, true, false},
		{"已阻断", testTenant, testEnv, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FilteredDirectory(entries, testTenant, testEnv, tc.tenant, tc.env,
				tc.revoked, tc.blocked)
			assertCode(t, err, specconst.Forbidden)
			if len(got) != 0 {
				t.Fatalf("越权投影泄露对象、回执或 Location: %+v", got)
			}
		})
	}
	t.Run("正常目录剔除阻断项", func(t *testing.T) {
		got, err := FilteredDirectory(entries, testTenant, testEnv, testTenant, testEnv, false, false)
		if err != nil || len(got) != 1 || got[0].ResourceID != "res-visible" {
			t.Fatalf("目录过滤结果不符: %+v err=%v", got, err)
		}
	})
	t.Run("转交与集合变更互不代签", func(t *testing.T) {
		_, err := TransferAndOwnerChange(true, false)
		assertCode(t, err, specconst.Forbidden)
		_, err = TransferAndOwnerChange(false, true)
		assertCode(t, err, specconst.Forbidden)
		trace, err := TransferAndOwnerChange(true, true)
		if err != nil || trace.TransferAudit != stepTransfer ||
			trace.OwnerAudit != stepOwnerChange || trace.GovernanceRevisionChanged {
			t.Fatalf("分别验权留痕不符: %+v err=%v", trace, err)
		}
	})
}

func TestExactDependencyReadback(t *testing.T) {
	locked := LockedDependency{Version: "v2", Digest: "sha256:dep"}
	cases := []struct {
		name, gotVersion, gotDigest string
		sealed, generation, gate    bool
		want                        specconst.Code
	}{
		{"草稿不读回", "v2", "sha256:dep", false, false, false, specconst.DependencyDown},
		{"代次变化需重读", "v2", "sha256:dep", true, true, false, specconst.DependencyDown},
		{"门禁修订变化需重读", "v2", "sha256:dep", true, false, true, specconst.DependencyDown},
		{"依赖错版", "v3", "sha256:dep", true, false, false, specconst.Conflict},
		{"摘要不符", "v2", "sha256:other", true, false, false, specconst.Conflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ReadExactDependency(locked, tc.sealed, tc.gotVersion, tc.gotDigest,
				tc.generation, tc.gate)
			assertCode(t, err, tc.want)
		})
	}
	t.Run("确切锁定读回一致", func(t *testing.T) {
		if err := ReadExactDependency(locked, true, "v2", "sha256:dep", false, false); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("关系不读草稿", func(t *testing.T) {
		assertCode(t, ReadRelations(false), specconst.DependencyDown)
		if err := ReadRelations(true); err != nil {
			t.Fatal(err)
		}
	})
}

func TestChangeSideWritesOnlyChangedSide(t *testing.T) {
	cases := []struct {
		name, scenario             string
		baseline, resource, target bool
		want                       []ChangeSide
	}{
		{"未改直接退出", "exit", true, false, false, nil},
		{"未改普通保存", "save", true, false, false, nil},
		{"改后恢复原值再普通保存", "restore", true, false, false, nil},
		{"只改资源侧", "edit", true, true, false, []ChangeSide{sideResource}},
		{"只改目标侧", "edit", true, false, true, []ChangeSide{sideTarget}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writes, err := DecideChange(tc.baseline, tc.resource, tc.target)
			if err != nil {
				t.Fatal(err)
			}
			if len(writes) != len(tc.want) {
				t.Fatalf("编辑写请求次数不符: got=%v want=%v", writes, tc.want)
			}
			for i := range writes {
				if writes[i] != tc.want[i] {
					t.Fatalf("写到了未改的一侧: got=%v want=%v", writes, tc.want)
				}
			}
		})
	}
	t.Run("基线不明先查证", func(t *testing.T) {
		_, err := DecideChange(false, false, false)
		assertCode(t, err, specconst.DependencyDown)
	})
	t.Run("版本相同不判定无需发布", func(t *testing.T) {
		if PublicationNeeded(false, true) || !PublicationNeeded(true, true) {
			t.Fatal("以版本相同替代业务变更判定")
		}
	})
}

func TestCandidatePointsStayIsolated(t *testing.T) {
	t.Run("候选开关恒为关闭", func(t *testing.T) {
		points := CandidatePoints()
		for name, enabled := range points {
			if enabled {
				t.Fatalf("候选被启用: %s", name)
			}
		}
		if TryRegisterCandidate(candidateOwnersPath) || CandidateLedgerSigned() {
			t.Fatal("候选注册尝试被接受或台账已联签")
		}
	})
	t.Run("候选不进入注册集合", func(t *testing.T) {
		for _, op := range contract.Registered() {
			if op.Candidate {
				t.Fatalf("候选被注册: %s", op.Path)
			}
			for point := range CandidatePoints() {
				if point == op.Method+" "+op.Path {
					t.Fatalf("候选装配点被挂载: %s", point)
				}
			}
		}
	})
	t.Run("台账不写成已联签", func(t *testing.T) {
		assertNoUpgradeWording(t, gatePendingRows(t))
	})
	t.Run("续办步骤常量互不串用", func(t *testing.T) {
		if stepListVersions == stepReadVersion {
			t.Fatal("列表与直读步骤被串用")
		}
		r := NewRegistry()
		if _, err := r.Register(validCommand()); err != nil {
			t.Fatal(err)
		}
		id, version := resourceIDPrefix+testKey, versionIDPrefix+testKey
		noHeader, draft, err := r.LocateDraft(id, version, false)
		if err != nil || len(noHeader) != 2 ||
			noHeader[0] != stepListVersions || noHeader[1] != stepReadVersion ||
			draft.ETag != draftETag || draft.Status != draftStatus {
			t.Fatalf("无头线规不符: %v %+v err=%v", noHeader, draft, err)
		}
		withHeader, _, err := r.LocateDraft(id, version, true)
		if err != nil || len(withHeader) != 1 || withHeader[0] != stepReadVersion {
			t.Fatalf("有头线规不符: %v err=%v", withHeader, err)
		}
	})
	t.Run("缺可信版本由用户选定", func(t *testing.T) {
		r := NewRegistry()
		if _, err := r.Register(validCommand()); err != nil {
			t.Fatal(err)
		}
		id, version := resourceIDPrefix+testKey, versionIDPrefix+testKey
		steps, draft, err := r.LocateDraft(id, "", false)
		if err != nil || len(steps) != 1 || steps[0] != stepListVersions ||
			draft.VersionID != "" {
			t.Fatalf("缺可信版本未按列表由用户选定: %v %+v err=%v", steps, draft, err)
		}
		step, _, err := r.SelectDraft(id, version)
		if err != nil || step != stepReadVersion {
			t.Fatalf("用户选定后未直读 51: step=%d err=%v", step, err)
		}
		_, _, err = r.SelectDraft(id, "")
		assertCode(t, err, specconst.VersionAbsent)
	})
}
