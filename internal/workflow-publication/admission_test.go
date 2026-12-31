package workflowpublication

import (
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 工作流发布交接用例只核对权威读回与准入判定，不作真实联验或放行证据。
const (
	// 工作流操作，固定取值，口径以正式文档为准
	wfOperation = "operation-1"
	// 工作流绑定，固定取值，口径以正式文档为准
	wfBinding = "binding-1"
	// 工作流版本，固定取值，口径以正式文档为准
	wfVersion = "version-1"
	// 工作流摘要，固定取值，口径以正式文档为准
	wfDigest = "sha256:definition"
	// 工作流清单，固定取值，口径以正式文档为准
	wfManifest = "sha256:manifest"
	// 工作流键，固定取值，口径以正式文档为准
	wfKey = "downstream-key-1"
)

func wfNow() time.Time { return time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC) }

func wfReadbacks() []AuthorityReadback {
	return []AuthorityReadback{
		{Source: authorityLifecycle, Authoritative: true, Action: handoffAction,
			OperationID: wfOperation, BindingID: wfBinding, VersionID: wfVersion,
			DefinitionDigest: wfDigest, ManifestDigest: wfManifest},
		{Source: authorityAdmissionOutcome, Authoritative: true, Admission: admissionOpen},
	}
}

func assertWfCode(t *testing.T, err error, want specconst.Code) {
	t.Helper()
	if err == nil || specconst.CodeOf(err) != want {
		t.Fatalf("拒绝码不符: got=%v want=%d", err, want)
	}
}

func wfCheck(readbacks []AuthorityReadback) error {
	return CheckWorkflowPublicationAuthority(readbacks, handoffAction, wfOperation,
		wfBinding, wfVersion, wfDigest, wfManifest)
}

func TestCheckWorkflowPublicationAuthority(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]AuthorityReadback) []AuthorityReadback
		want   specconst.Code
	}{
		{"缺 ADMISSION_OUTCOME", func(in []AuthorityReadback) []AuthorityReadback {
			return in[:1]
		}, specconst.DependencyDown},
		{"缺 LIFECYCLE", func(in []AuthorityReadback) []AuthorityReadback {
			return in[1:]
		}, specconst.DependencyDown},
		{"非权威读回", func(in []AuthorityReadback) []AuthorityReadback {
			in[1].Authoritative = false
			return in
		}, specconst.DependencyDown},
		{"重复 LIFECYCLE", func(in []AuthorityReadback) []AuthorityReadback {
			return append(in, in[0])
		}, specconst.DependencyDown},
		{"未知读回来源", func(in []AuthorityReadback) []AuthorityReadback {
			in[0].Source = "UNKNOWN"
			return in
		}, specconst.DependencyDown},
		{"准入 CLOSED", func(in []AuthorityReadback) []AuthorityReadback {
			in[1].Admission = admissionClosed
			return in
		}, specconst.Forbidden},
		{"动作不一致", func(in []AuthorityReadback) []AuthorityReadback {
			in[0].Action = "CREATE"
			return in
		}, specconst.Invalid},
		{"绑定或版本变化", func(in []AuthorityReadback) []AuthorityReadback {
			in[0].BindingID = "binding-2"
			return in
		}, specconst.Invalid},
		{"双摘要变化", func(in []AuthorityReadback) []AuthorityReadback {
			in[0].ManifestDigest = "sha256:other"
			return in
		}, specconst.Invalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertWfCode(t, wfCheck(tc.mutate(wfReadbacks())), tc.want)
		})
	}
	t.Run("同一权威视图的当前 OPEN", func(t *testing.T) {
		if err := wfCheck(wfReadbacks()); err != nil {
			t.Fatal(err)
		}
		assertWfCode(t, CheckWorkflowPublicationAuthority(wfReadbacks(), "CREATE",
			wfOperation, wfBinding, wfVersion, wfDigest, wfManifest), specconst.Invalid)
	})
	t.Run("准入状态只按权威读回", func(t *testing.T) {
		state, err := WorkflowPublicationAdmission(wfReadbacks())
		if err != nil || state != admissionOpen {
			t.Fatalf("准入状态不符: %q err=%v", state, err)
		}
		closed := wfReadbacks()
		closed[1].Admission = admissionClosed
		state, err = WorkflowPublicationAdmission(closed)
		if err != nil || state != admissionClosed {
			t.Fatalf("关闭准入未被读出: %q err=%v", state, err)
		}
		invalid := wfReadbacks()
		invalid[1].Admission = "UNKNOWN"
		_, err = WorkflowPublicationAdmission(invalid)
		assertWfCode(t, err, specconst.DependencyDown)
	})
}

func TestMultiTargetAdmissionAndHandoffUnknown(t *testing.T) {
	t.Run("多目标任一未许可不部分生效", func(t *testing.T) {
		assertWfCode(t, MultiTargetAdmission([]string{admissionOpen, admissionClosed}),
			specconst.Forbidden)
		assertWfCode(t, MultiTargetAdmission([]string{admissionOpen, "UNKNOWN"}),
			specconst.Forbidden)
		if err := MultiTargetAdmission([]string{admissionOpen, admissionOpen}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("严格 ABSENT 才同键同参重交", func(t *testing.T) {
		now := wfNow()
		absent := Evidence{Authorized: true, TargetMatched: true, Authoritative: true,
			Record: NoRegistrationAndNoPendingConsumption, ContinuousHistory: true,
			FirstEligibleAt: now.Add(-time.Hour), CoveredFrom: now.Add(-2 * time.Hour),
			CoveredThrough: now, CheckedAt: now, LookupUntil: now.Add(time.Hour)}
		allowed, err := HandoffUnknownAllowsResubmit(absent)
		if err != nil || !allowed {
			t.Fatalf("严格 ABSENT 未允许重交: %v err=%v", allowed, err)
		}
		broken := absent
		broken.ContinuousHistory = false
		allowed, err = HandoffUnknownAllowsResubmit(broken)
		if err != nil || allowed {
			t.Fatalf("断档历史被当作 ABSENT: %v err=%v", allowed, err)
		}
		accepted := absent
		accepted.Record, accepted.OperationID = AcceptedAndConsumed, wfOperation
		allowed, err = HandoffUnknownAllowsResubmit(accepted)
		if err != nil || allowed {
			t.Fatalf("已受理被当作可重交: %v err=%v", allowed, err)
		}
		unauthorized := absent
		unauthorized.Authorized = false
		_, err = HandoffUnknownAllowsResubmit(unauthorized)
		assertWfCode(t, err, specconst.Unauthorized)
	})
	t.Run("交接未知按原下游键查证不增路由", func(t *testing.T) {
		if err := LookupUsesOriginalDownstreamKey(wfKey, wfKey); err != nil {
			t.Fatal(err)
		}
		assertWfCode(t, LookupUsesOriginalDownstreamKey(wfKey, "other-key"),
			specconst.Invalid)
		if LocalAcceptedIsDomainAcceptance(localAccepted) {
			t.Fatal("本域 202 被写成发布域受理")
		}
	})
}
