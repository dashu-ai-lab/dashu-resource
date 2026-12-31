package evaluationevidence

import (
	"os"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 评测用例只核对机制层判定，构造样本与本机夹具不作真实评测证据。
const (
	// 评测运行，固定取值，口径以正式文档为准
	evalRun = "run-1"
	// 评测摘要，固定取值，口径以正式文档为准
	evalDigest = "sha256:evidence"
)

func evalLock() RunLock {
	return RunLock{Candidate: "cand-1", Dependency: "dep-1",
		Dataset: "dataset-v1", Policy: "policy-v1"}
}

func evalEvidence() Evidence {
	return Evidence{RunID: evalRun, Result: resultPass, Digest: evalDigest,
		Complete: true, Locked: evalLock(), Current: evalLock()}
}

func evalKey() command.Key {
	return command.Key{Tenant: "tenant-a", Environment: "prod",
		Client: "evaluation-worker", Operation: "submitResult", Key: evalRun}
}

func assertEvalCode(t *testing.T, err error, want specconst.Code) {
	t.Helper()
	if err == nil || specconst.CodeOf(err) != want {
		t.Fatalf("拒绝码不符: got=%v want=%d", err, want)
	}
}

func TestExactVersionedArtifactsAndRunLocks(t *testing.T) {
	cases := []struct {
		name, version string
		want          specconst.Code
	}{
		{"缺 version_id", "", specconst.Invalid},
		{"指向 latest", latestVersion, specconst.Invalid},
		{"可变标签", "~v1", specconst.Invalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ArtifactLocation(VersionedArtifact{Kind: "dataset",
				ID: "dataset-1", VersionID: tc.version})
			assertEvalCode(t, err, tc.want)
		})
	}
	t.Run("Location 必含确切 version_id", func(t *testing.T) {
		location, err := ArtifactLocation(VersionedArtifact{Kind: "dataset",
			ID: "dataset-1", VersionID: "v1"})
		if err != nil || !strings.Contains(location, versionIDParam+"=v1") ||
			strings.Contains(location, latestVersion) {
			t.Fatalf("Location 未锁确切版本: %q err=%v", location, err)
		}
	})
	lockCases := []struct {
		name   string
		mutate func(*RunLock)
	}{
		{"候选版本不符", func(l *RunLock) { l.Candidate = "cand-2" }},
		{"依赖版本不符", func(l *RunLock) { l.Dependency = "dep-2" }},
		{"数据集版本不符", func(l *RunLock) { l.Dataset = "dataset-v2" }},
		{"策略版本不符", func(l *RunLock) { l.Policy = "policy-v2" }},
		{"锁定值指向 latest", func(l *RunLock) { l.Policy = latestVersion }},
	}
	for _, tc := range lockCases {
		t.Run(tc.name, func(t *testing.T) {
			submitted := evalLock()
			tc.mutate(&submitted)
			assertEvalCode(t, VerifyRunLock(evalLock(), submitted), specconst.Invalid)
		})
	}
	t.Run("锁定条件一致", func(t *testing.T) {
		if err := VerifyRunLock(evalLock(), evalLock()); err != nil {
			t.Fatal(err)
		}
	})
	receiptCases := []struct {
		name   string
		mutate func(*SampleReceipt)
	}{
		{"缺独立 Job 身份", func(r *SampleReceipt) { r.JobID = "" }},
		{"缺原 run 绑定", func(r *SampleReceipt) { r.RunID = "run-2" }},
		{"缺 attempt 绑定", func(r *SampleReceipt) { r.Attempt = 0 }},
		{"缺不可变样本引用", func(r *SampleReceipt) { r.SampleRef = "" }},
		{"样本引用指向 latest", func(r *SampleReceipt) { r.SampleRef = latestVersion }},
	}
	for _, tc := range receiptCases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := SampleReceipt{JobID: "job-1", RunID: evalRun,
				Attempt: 1, SampleRef: "sample-v1"}
			tc.mutate(&receipt)
			assertEvalCode(t, VerifySampleReceipt(receipt, evalRun), specconst.Invalid)
		})
	}
}

func TestImmutableEvidenceAndPublicationPort(t *testing.T) {
	submitCases := []struct {
		name   string
		mutate func(*Evidence)
		want   specconst.Code
	}{
		{"样本不完整", func(e *Evidence) { e.Complete = false }, specconst.Conflict},
		{"证据过期", func(e *Evidence) { e.Expired = true }, specconst.Conflict},
		{"结果 UNKNOWN", func(e *Evidence) { e.Result = resultUnknown }, specconst.Conflict},
		{"缺证据摘要", func(e *Evidence) { e.Digest = "" }, specconst.Conflict},
		{"锁定条件变化", func(e *Evidence) { e.Current.Policy = "policy-v2" },
			specconst.Invalid},
	}
	for _, tc := range submitCases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evalEvidence()
			tc.mutate(&ev)
			_, err := NewEvaluation().SubmitEvidence(evalKey(), ev)
			assertEvalCode(t, err, tc.want)
		})
	}
	t.Run("重复同参报送不新增第二份证据", func(t *testing.T) {
		e := NewEvaluation()
		record, err := e.SubmitEvidence(evalKey(), evalEvidence())
		if err != nil || !record.Immutable || record.Result != resultPass ||
			record.RunID != evalRun {
			t.Fatalf("证据未与原运行绑定: %+v err=%v", record, err)
		}
		again, err := e.SubmitEvidence(evalKey(), evalEvidence())
		if err != nil || again.ID != record.ID || e.EvidenceCount() != 1 {
			t.Fatalf("重复报送新增第二份证据: %+v count=%d err=%v",
				again, e.EvidenceCount(), err)
		}
		changed := evalEvidence()
		changed.Digest = "sha256:other"
		_, err = e.SubmitEvidence(evalKey(), changed)
		assertEvalCode(t, err, specconst.ReplayClash)
	})
	portCases := []struct {
		name string
		args [8]bool
	}{
		{"审批未消费", [8]bool{true, true, true, false, true, true, true, true}},
		{"目标读回不符", [8]bool{true, true, true, true, false, true, true, true}},
		{"普通入口未确认", [8]bool{true, true, true, true, true, false, true, true}},
		{"候选不一致", [8]bool{false, true, true, true, true, true, true, true}},
		{"依赖不一致", [8]bool{true, false, true, true, true, true, true, true}},
		{"策略版本变化", [8]bool{true, true, false, true, true, true, true, true}},
		{"当前无权", [8]bool{true, true, true, true, true, true, false, true}},
	}
	for _, tc := range portCases {
		t.Run(tc.name, func(t *testing.T) {
			record := EvidenceRecord{ID: "evidence-1", RunID: evalRun,
				Result: resultPass, Immutable: true}
			phase, err := PublicationEvidencePort(record, tc.args[0], tc.args[1],
				tc.args[2], tc.args[3], tc.args[4], tc.args[5], tc.args[6])
			if err != nil || phase != command.PhaseReconciling {
				t.Fatalf("PASS 被当作可激活: %s err=%v", phase, err)
			}
		})
	}
	t.Run("门禁齐全才写 SUCCEEDED", func(t *testing.T) {
		record := EvidenceRecord{ID: "evidence-1", RunID: evalRun,
			Result: resultPass, Immutable: true}
		phase, err := PublicationEvidencePort(record, true, true, true, true, true, true, true)
		if err != nil || phase != command.PhaseSucceeded {
			t.Fatalf("发布门禁端口不符: %s err=%v", phase, err)
		}
	})
}

func TestEvaluationCandidatesAndLedgerDifferences(t *testing.T) {
	t.Run("8 项评测私有候选默认关闭", func(t *testing.T) {
		points := EvaluationCandidates()
		if len(points) != evaluationCandidates {
			t.Fatalf("候选数量不符: %d", len(points))
		}
		for path, enabled := range points {
			if enabled {
				t.Fatalf("评测候选被启用: %s", path)
			}
		}
		evalCount := 0
		for _, op := range contract.Candidates() {
			if op.Domain == contract.DomainEval {
				evalCount++
			}
		}
		if evalCount != evaluationCandidates || CandidateRegistrationIgnored(pathOf(points)) {
			t.Fatalf("候选目录与开关不符: %d", evalCount)
		}
	})
	t.Run("9 项待补机器稿与键值域差异只作台账登记", func(t *testing.T) {
		if PendingMachineDrafts() != pendingDrafts {
			t.Fatal("待补机器稿数量不符")
		}
		evalMin, evalMax, sentMin, sentMax := IdempotencyDomains()
		if evalMin != evalKeyMin || evalMax != evalKeyMax ||
			sentMin != sentKeyMin || sentMax != sentKeyMax || evalMin == sentMin {
			t.Fatal("1–128 与 16–128 差异未被登记")
		}
		path, candidates, domains := LedgerKeywords()
		body, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(body), candidates) ||
			!strings.Contains(string(body), domains) {
			t.Fatal("候选与幂等键值域差异未写入台账")
		}
	})
	t.Run("评测不阻塞无关计划且不改写跨域事实", func(t *testing.T) {
		if PlanBlockedByEvaluation(false) || PlanBlockedByEvaluation(true) {
			t.Fatal("评测候选关闭阻塞了发布计划")
		}
		writes := EvaluationWrites()
		for _, forbidden := range []string{"resource_version", "binding_version", "pointer"} {
			for _, write := range writes {
				if write == forbidden {
					t.Fatalf("评测改写了跨域事实: %s", write)
				}
			}
		}
		if len(writes) != 0 {
			t.Fatal("评测产生了跨域写入")
		}
	})
	t.Run("证据等级误标被判不符", func(t *testing.T) {
		for _, basis := range []string{basisConstructedSample, basisLocalFixture} {
			assertEvalCode(t, EvidenceGradeConforms(basis, EvidenceFormalAcceptance),
				specconst.Conflict)
			assertEvalCode(t, EvidenceGradeConforms(basis, EvidenceRealComponent),
				specconst.Conflict)
			if err := EvidenceGradeConforms(basis, EvidenceSimulation); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func pathOf(points map[string]bool) string {
	for path := range points {
		return path
	}
	return ""
}
