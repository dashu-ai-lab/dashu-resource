package deliverypublication

import (
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 发布域用例只核对机制层判定，调用轨迹不是真实目标侧读回或入口确认证据。
const (
	// 发布键，固定取值，口径以正式文档为准
	pubKey = "downstream-key-1"
	// 发布操作，固定取值，口径以正式文档为准
	pubOperation = "operation-1"
	// 发布绑定，固定取值，口径以正式文档为准
	pubBinding = "binding-1"
	// 发布摘要，固定取值，口径以正式文档为准
	pubDigest = "sha256:plan"
)

func pubNow() time.Time { return time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC) }

func pubIdentity() BindingIdentity {
	return BindingIdentity{Tenant: "tenant-a", Environment: "prod", Engine: "WORKFLOW",
		Lane: "lane-a", BindingID: pubBinding, BindingVersionID: "bv-1",
		ResourceVersionID: "rv-1", Generation: 1}
}

func pubSubmission() FirstSubmission {
	return FirstSubmission{Key: command.Key{Tenant: "tenant-a", Environment: "prod",
		Client: "control-panel", Operation: stepSubmit, Key: pubKey},
		Identity: pubIdentity(), PreviewDigest: pubDigest,
		InputDigest: "sha256:input", Generation: 1, ApprovalID: "approval-a"}
}

func pubOperationKey() command.Key {
	return command.Key{Tenant: "tenant-a", Environment: "prod",
		Client: "control-panel", Operation: stepStartOperation, Key: pubKey}
}

func assertPubCode(t *testing.T, err error, want specconst.Code) {
	t.Helper()
	if err == nil || specconst.CodeOf(err) != want {
		t.Fatalf("拒绝码不符: got=%v want=%d", err, want)
	}
}

func TestPreviewAndIdentityKinds(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BindingIdentity)
	}{
		{"版本串用", func(id *BindingIdentity) { id.BindingVersionID = id.ResourceVersionID }},
		{"代次缺失", func(id *BindingIdentity) { id.Generation = 0 }},
		{"绑定坐标不完整", func(id *BindingIdentity) { id.BindingID = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := pubIdentity()
			tc.mutate(&id)
			assertPubCode(t, VerifyIdentityKinds(id), specconst.Invalid)
		})
	}
	t.Run("身份坐标合法", func(t *testing.T) {
		if err := VerifyIdentityKinds(pubIdentity()); err != nil {
			t.Fatal(err)
		}
	})
	req := PreviewRequest{BindingID: pubBinding, PlanDigest: pubDigest,
		Targets: []string{"target-a"}, Generation: 1}
	t.Run("预览零副作用且展示摘要目标代次", func(t *testing.T) {
		p := NewPublication()
		out, err := Preview(pubIdentity(), req)
		if err != nil || out.SideEffects != 0 || out.RecomputeRequired ||
			out.Digest != pubDigest || out.Generation != 1 ||
			len(out.Targets) != 1 || out.Targets[0] != "target-a" || len(p.Steps()) != 0 {
			t.Fatalf("预览产生了副作用或代次占位: %+v err=%v steps=%v", out, err, p.Steps())
		}
	})
	t.Run("预览代次不符或绑定不符", func(t *testing.T) {
		stale := req
		stale.Generation = 2
		assertPubCode(t, previewError(stale), specconst.Conflict)
		other := req
		other.BindingID = "binding-2"
		assertPubCode(t, previewError(other), specconst.Conflict)
	})
	t.Run("预览过期需重算并确认", func(t *testing.T) {
		expired := req
		expired.Expired = true
		out, err := Preview(pubIdentity(), expired)
		assertPubCode(t, err, specconst.Conflict)
		if !out.RecomputeRequired || out.SideEffects != 0 {
			t.Fatalf("过期预览未要求重算: %+v", out)
		}
	})
}

func previewError(req PreviewRequest) error {
	_, err := Preview(pubIdentity(), req)
	return err
}

func TestFirstSubmissionReplay(t *testing.T) {
	p := NewPublication()
	cmd := pubSubmission()
	first, err := p.SubmitFirst(cmd)
	if err != nil || first != approvalPath+"approval-"+pubKey {
		t.Fatalf("首次送审回执不符: %q err=%v", first, err)
	}
	t.Run("封存命令唯一", func(t *testing.T) {
		steps := p.Steps()
		count := 0
		for _, step := range steps {
			if step == stepSealDraft {
				count++
			}
		}
		if count != 1 || len(steps) != 1 {
			t.Fatalf("封存命令不唯一: %v", steps)
		}
	})
	t.Run("同键同参查原结果", func(t *testing.T) {
		again, err := p.SubmitFirst(cmd)
		if err != nil || again != first {
			t.Fatalf("重放未返回原审批对象: %q err=%v", again, err)
		}
		steps := p.Steps()
		if len(steps) != 2 || steps[1] != stepSubmit {
			t.Fatalf("重放新建了封存命令: %v", steps)
		}
	})
	t.Run("同键异参拒绝", func(t *testing.T) {
		changed := cmd
		changed.InputDigest = "sha256:other"
		_, err := p.SubmitFirst(changed)
		assertPubCode(t, err, specconst.ReplayClash)
	})
	t.Run("预览过期或计划变化拒绝", func(t *testing.T) {
		expired, changed := cmd, cmd
		expired.Expired, changed.PlanChanged = true, true
		expired.Key.Key, changed.Key.Key = "key-expired", "key-changed"
		assertPubCode(t, firstSubmissionError(p, expired), specconst.Conflict)
		assertPubCode(t, firstSubmissionError(p, changed), specconst.Conflict)
		assertPubCode(t, firstSubmissionError(p, FirstSubmission{
			Key: cmd.Key, Identity: cmd.Identity, InputDigest: cmd.InputDigest,
			ApprovalID: cmd.ApprovalID, Generation: cmd.Generation,
		}), specconst.Invalid)
	})
}

func firstSubmissionError(p *Publication, cmd FirstSubmission) error {
	_, err := p.SubmitFirst(cmd)
	return err
}

func TestStartOperationAndConsumptionUnknown(t *testing.T) {
	start := func(p *Publication, key command.Key, auth, approval, consumed, plan bool) (StartResult, error) {
		return p.StartOperation(key, pubOperation, auth, approval, consumed, plan, pubNow())
	}
	cases := []struct {
		name                           string
		auth, approval, consumed, plan bool
		want                           specconst.Code
	}{
		{"授权读回缺失", false, true, true, true, specconst.PolicyDown},
		{"批准失效", true, false, true, true, specconst.Conflict},
		{"计划实质变化", true, true, true, false, specconst.Conflict},
		{"批准消费未知", true, true, false, true, specconst.UpstreamTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := start(NewPublication(), pubOperationKey(), tc.auth, tc.approval,
				tc.consumed, tc.plan)
			assertPubCode(t, err, tc.want)
		})
	}
	t.Run("消费未知不下发且无受理 Location", func(t *testing.T) {
		out, err := start(NewPublication(), pubOperationKey(), true, true, false, true)
		assertPubCode(t, err, specconst.UpstreamTimeout)
		if out.Location != "" || out.Phase != command.PhaseAuthorizing {
			t.Fatalf("消费未知仍下发或返回 202: %+v", out)
		}
	})
	t.Run("持久受理与重启后同一原操作", func(t *testing.T) {
		p := NewPublication()
		out, err := start(p, pubOperationKey(), true, true, true, true)
		if err != nil || out.Phase != command.PhaseQueued ||
			out.Location != operationsPath+pubOperation {
			t.Fatalf("持久受理不符: %+v err=%v", out, err)
		}
		again, err := start(p, pubOperationKey(), true, true, true, true)
		if err != nil || again.Location != out.Location ||
			again.Phase != command.PhaseQueued {
			t.Fatalf("重启后不是同一原操作或阶段陈旧: %+v err=%v", again, err)
		}
	})
}

func TestRecoveryLeaseAndStableTargetKey(t *testing.T) {
	t.Run("稳定目标键不随重试变化", func(t *testing.T) {
		first := StableTargetKey(pubOperation, "target-a", "write")
		if first != StableTargetKey(pubOperation, "target-a", "write") ||
			first == StableTargetKey(pubOperation, "target-b", "write") {
			t.Fatal("稳定目标键不唯一")
		}
	})
	recoverCases := []struct {
		name string
		args [5]bool
		want RecoveryAction
	}{
		{"目标已应用补记回执", [5]bool{true, false, true, true, true}, RecoveryReceipt},
		{"未排除的副作用保持对账", [5]bool{false, false, true, true, true}, RecoveryReconcile},
		{"明确未应用且仍获准才补发", [5]bool{false, true, true, true, false}, RecoveryResupply},
		{"批准失效不补发", [5]bool{false, true, false, true, true}, RecoveryReconcile},
		{"目标无去重或条件写转人工", [5]bool{false, true, true, false, false}, RecoveryManual},
	}
	for _, tc := range recoverCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Recover(tc.args[0], tc.args[1], tc.args[2], tc.args[3], tc.args[4])
			if err != nil || got != tc.want {
				t.Fatalf("恢复裁决不符: got=%s err=%v", got, err)
			}
		})
	}
	t.Run("批准后崩溃由原操作接管", func(t *testing.T) {
		p := NewPublication()
		if _, err := p.StartOperation(pubOperationKey(), pubOperation,
			true, true, false, true, pubNow()); err == nil {
			t.Fatal("批准消费未知未返回未决")
		}
		pending := p.ScanPending(pubNow().Add(2 * time.Minute))
		if len(pending) != 1 || pending[0].OperationID != pubOperation {
			t.Fatalf("未决操作未被扫描: %+v", pending)
		}
		generation, err := p.ClaimOperation(pubOperation, "worker-b", pubNow().Add(2*time.Minute))
		if err != nil || generation == 0 {
			t.Fatalf("接管未递增执行代次: %d err=%v", generation, err)
		}
	})
	t.Run("目标写入后回执前补记不重复写", func(t *testing.T) {
		p := NewPublication()
		if _, err := p.StartOperation(pubOperationKey(), pubOperation,
			true, true, true, true, pubNow()); err != nil {
			t.Fatal(err)
		}
		generation, err := p.ClaimOperation(pubOperation, "worker-c", pubNow().Add(2*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.PersistTargetIntent(pubOperation, generation, "target-a", pubDigest); err != nil {
			t.Fatal(err)
		}
		action, err := Recover(true, false, true, true, true)
		if err != nil || action != RecoveryReceipt {
			t.Fatalf("目标已应用未走补记回执: %s err=%v", action, err)
		}
		if err := p.RecordTargetReadback(pubOperation, generation, "target-a", pubDigest); err != nil {
			t.Fatal(err)
		}
		assertPubCode(t, p.RecordTargetReadback(pubOperation, generation-1,
			"target-a", pubDigest), specconst.Conflict)
	})
}

func TestTargetReadbackOnlyConsistentAdvances(t *testing.T) {
	consistent := TargetReadback{Target: "target-a", Expected: pubDigest, Actual: pubDigest,
		Kind: TargetReadOnly, Trace: TargetTrace{ReadBack: true}}
	cases := []struct {
		name   string
		mutate func(*TargetReadback)
		want   specconst.Code
	}{
		{"只读目标创建副本", func(r *TargetReadback) { r.Trace.CopyCreated = true },
			specconst.Conflict},
		{"只读目标配置写入", func(r *TargetReadback) { r.Trace.ConfigWritten = true },
			specconst.Conflict},
		{"只读目标写回执", func(r *TargetReadback) { r.Trace.WriteReceipt = true },
			specconst.Conflict},
		{"缺实际读回", func(r *TargetReadback) { r.Trace.ReadBack = false },
			specconst.DependencyDown},
		{"读回结果未知", func(r *TargetReadback) { r.Unknown = true },
			specconst.UpstreamTimeout},
		{"读回错版", func(r *TargetReadback) { r.Actual = "sha256:other" },
			specconst.Conflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readback := consistent
			tc.mutate(&readback)
			assertPubCode(t, VerifyTargetReadback(readback), tc.want)
		})
	}
	t.Run("只读一致读回可推进", func(t *testing.T) {
		if err := VerifyTargetReadback(consistent); err != nil {
			t.Fatal(err)
		}
		if consistent.Trace.WriteReceipt || consistent.Trace.CopyCreated ||
			consistent.Trace.ConfigWritten {
			t.Fatal("只读目标出现写入轨迹")
		}
	})
}

func TestPointerCommitAndActivationThreshold(t *testing.T) {
	t.Run("错泳道不回退默认目标", func(t *testing.T) {
		assertPubCode(t, VerifyProbeLane(probeLane, defaultLane), specconst.Forbidden)
		if err := VerifyProbeLane(probeLane, probeLane); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("候选写入后默认流量仍走旧绑定", func(t *testing.T) {
		got, err := DefaultTrafficBinding(true, true, true, "binding-old")
		if err != nil || got != "binding-old" {
			t.Fatalf("默认流量被切到候选: %q err=%v", got, err)
		}
		assertPubCode(t, defaultTrafficError(false, true, "binding-old"),
			specconst.DependencyDown)
		assertPubCode(t, defaultTrafficError(true, false, "binding-old"),
			specconst.Forbidden)
		assertPubCode(t, defaultTrafficError(true, true, ""), specconst.Forbidden)
	})
	t.Run("条件提交与迟到回执", func(t *testing.T) {
		p := NewPublication()
		if err := p.CommitPointer(probeLane, 0, false, true, true, "binding-new"); err != nil {
			t.Fatal(err)
		}
		if p.Pointer() != "binding-new" {
			t.Fatal("一次条件提交未生效")
		}
		assertPubCode(t, p.CommitPointer(probeLane, 0, true, true, true, "binding-other"),
			specconst.Conflict)
		assertPubCode(t, p.CommitPointer(probeLane, 1, false, true, true, "binding-other"),
			specconst.Conflict)
		assertPubCode(t, p.CommitPointer(probeLane, 0, false, false, true, "binding-other"),
			specconst.DependencyDown)
		assertPubCode(t, p.CommitPointer(probeLane, 0, false, true, false, "binding-other"),
			specconst.DependencyDown)
		assertPubCode(t, p.CommitPointer(defaultLane, 0, false, true, true, "binding-other"),
			specconst.Forbidden)
		if p.Pointer() != "binding-new" {
			t.Fatal("迟到回执或停用竞态切了生效指针")
		}
	})
	required := []string{"entry-a", "entry-b"}
	all := map[string]bool{"entry-a": true, "entry-b": true}
	activationCases := []struct {
		name                                    string
		confirmed                               map[string]bool
		timedOut, pointerOnly, newBlock, stable bool
	}{
		{"部分确认", map[string]bool{"entry-a": true}, false, false, false, true},
		{"入口超时", all, true, false, false, true},
		{"指针回执冒充入口回执", all, false, true, false, true},
		{"成功裁决前新增阻断", all, false, false, true, true},
		{"门禁修订变化", all, false, false, false, false},
	}
	for _, tc := range activationCases {
		t.Run(tc.name, func(t *testing.T) {
			phase, err := ActivationDecision(required, tc.confirmed, tc.timedOut,
				tc.pointerOnly, tc.newBlock, tc.stable)
			if err != nil || phase != command.PhaseReconciling {
				t.Fatalf("未保持 RECONCILING: %s err=%v", phase, err)
			}
		})
	}
	t.Run("全覆盖且门禁一致才写 SUCCEEDED", func(t *testing.T) {
		phase, err := ActivationDecision(required, all, false, false, false, true)
		if err != nil || phase != command.PhaseSucceeded {
			t.Fatalf("SUCCEEDED 门槛不符: %s err=%v", phase, err)
		}
		groups := EvidenceGroups()
		if len(groups) != 3 || groups[0] != EvidenceCandidate ||
			groups[1] != EvidencePointer || groups[2] != EvidenceEntry ||
			!ActivationEvidenceIsCandidateOnly() {
			t.Fatal("证据分组或候选口径不符")
		}
	})
}

func defaultTrafficError(authorityUp, approved bool, old string) error {
	_, err := DefaultTrafficBinding(true, approved, authorityUp, old)
	return err
}

func TestRecoveryAndEvidenceRaces(t *testing.T) {
	p := NewPublication()
	if _, err := p.StartOperation(pubOperationKey(), pubOperation,
		true, true, true, true, pubNow()); err != nil {
		t.Fatal(err)
	}
	t.Run("并发领取只有一个执行者持有租约", func(t *testing.T) {
		var wg sync.WaitGroup
		results := make([]error, 4)
		for i := range results {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				_, results[index] = p.ClaimOperation(pubOperation,
					"worker-"+string(rune('a'+index)), pubNow().Add(2*time.Minute))
			}(i)
		}
		wg.Wait()
		owned := 0
		for _, err := range results {
			if err == nil {
				owned++
			} else {
				assertPubCode(t, err, specconst.ConcurrentLimit)
			}
		}
		if owned != 1 {
			t.Fatalf("并发领取成功次数不符: %d", owned)
		}
	})
	t.Run("旧代次不补记成功不清后继目标", func(t *testing.T) {
		assertPubCode(t, p.MarkOperation(pubOperation, 0, command.PhaseSucceeded),
			specconst.Conflict)
		if p.Pointer() != "" {
			t.Fatal("旧代次切了生效指针")
		}
	})
	t.Run("预算耗尽告警转人工且不新建操作", func(t *testing.T) {
		phase, alert, err := BudgetExhausted(2, 3, 0)
		if err != nil || !alert || phase != command.PhaseReconciling {
			t.Fatalf("预算耗尽处置不符: %s alert=%v err=%v", phase, alert, err)
		}
		p.ManualAlert()
		steps := p.Steps()
		if steps[len(steps)-1] != stepManualAlert {
			t.Fatalf("未登记人工对账告警: %v", steps)
		}
		assertPubCode(t, budgetError(2, 3, 1), specconst.Conflict)
		phase, alert, err = BudgetExhausted(2, 2, 0)
		if err != nil || alert || phase != command.PhaseReconciling {
			t.Fatalf("未超预算却告警: %s alert=%v err=%v", phase, alert, err)
		}
	})
}

func budgetError(budget, attempts, operations int) error {
	_, _, err := BudgetExhausted(budget, attempts, operations)
	return err
}
