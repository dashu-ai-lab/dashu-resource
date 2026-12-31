package workflowpublication

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func testSubmission() (Submission, SubmissionSnapshot, time.Time) {
	now := time.Date(2026, time.December, 22, 14, 0, 0, 0, time.UTC)
	digest := "sha256:" + strings.Repeat("a", 64)
	key := SubmissionKey{Actor: LookupActor{Service: "definition", Employee: "employee", Tenant: "tenant",
		Environment: "test"}, Key: "definition-operation"}
	cmd := Submission{Key: key, Target: LookupTarget{WorkflowID: "workflow", VersionID: "version",
		ReleaseTargetRef: "release-target", DefinitionDigest: digest,
		ManifestDigest: "sha256:" + strings.Repeat("b", 64)}, BindingID: "binding", ApprovalID: "approval",
		InputDigest: "sha256:" + strings.Repeat("c", 64), ExpectedGeneration: 3}
	plan := ApprovedPlan{Target: cmd.Target, Actor: key.Actor, BindingID: cmd.BindingID, ApprovalID: cmd.ApprovalID,
		InputDigest: cmd.InputDigest, ExpectedGeneration: cmd.ExpectedGeneration, CurrentGeneration: 3,
		EligibleAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Approved: true}
	return cmd, SubmissionSnapshot{Key: key, Authoritative: true, Approval: ApprovalSlotFree, Plan: plan}, now
}

func TestSubmissionFirstRegistration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*SubmissionSnapshot, time.Time)
		step   SubmissionStep
		want   error
	}{
		{"首次只能登记", nil, ReserveFirst, nil},
		{"批准已被其他原键占用", func(s *SubmissionSnapshot, _ time.Time) {
			s.Approval = ApprovalSlotOccupied
		}, SubmissionWait, ErrSubmissionConflict},
		{"批准占用未知", func(s *SubmissionSnapshot, _ time.Time) {
			s.Approval = ApprovalSlotUnknown
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"普通查无行", func(s *SubmissionSnapshot, _ time.Time) {
			s.Authoritative = false
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"不是原键快照", func(s *SubmissionSnapshot, _ time.Time) {
			s.Key.Key = "another-key"
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"绑定代次已推进", func(s *SubmissionSnapshot, _ time.Time) {
			s.Plan.CurrentGeneration++
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"批准刚好到期", func(s *SubmissionSnapshot, now time.Time) {
			s.Plan.ExpiresAt = now
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"不是批准的工作流版本", func(s *SubmissionSnapshot, _ time.Time) {
			s.Plan.Target.VersionID = "other"
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"不是原批准输入", func(s *SubmissionSnapshot, _ time.Time) {
			s.Plan.InputDigest = s.Plan.Target.DefinitionDigest
		}, SubmissionWait, ErrSubmissionUnavailable},
		{"批准在另一个环境", func(s *SubmissionSnapshot, _ time.Time) {
			s.Plan.Actor.Environment = "other"
		}, SubmissionWait, ErrSubmissionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, snapshot, now := testSubmission()
			if tc.mutate != nil {
				tc.mutate(&snapshot, now)
			}
			got, err := DecideSubmission(true, cmd, snapshot, now)
			if !errors.Is(err, tc.want) || got != (SubmissionResult{Step: tc.step}) {
				t.Fatalf("判定 %+v，错误 %v，预期步骤 %v 和错误 %v", got, err, tc.step, tc.want)
			}
		})
	}
}

func TestSubmissionSameKeyReplay(t *testing.T) {
	for _, tc := range []struct {
		name       string
		phase      SubmissionPhase
		operation  string
		mutate     func(*Submission)
		authorized bool
		want       SubmissionResult
		err        error
	}{
		{"消费状态未知不重交", SubmissionReserved, "", nil, true, SubmissionResult{}, nil},
		{"原批准不再可用仍取原回执", SubmissionAccepted, "original", nil, true,
			SubmissionResult{Step: ReplayAccepted, OperationID: "original"}, nil},
		{"终止不再消费", SubmissionStopped, "", nil, true, SubmissionResult{Step: ReplayStopped}, nil},
		{"同键换绑定冲突", SubmissionAccepted, "original", func(c *Submission) { c.BindingID = "other" },
			true, SubmissionResult{}, ErrSubmissionConflict},
		{"同键换批准冲突", SubmissionReserved, "", func(c *Submission) { c.ApprovalID = "other" },
			true, SubmissionResult{}, ErrSubmissionConflict},
		{"错主体记录不披露", SubmissionAccepted, "original", func(c *Submission) { c.Key.Actor.Employee = "other" },
			true, SubmissionResult{}, ErrSubmissionUnavailable},
		{"待核对不披露引用", SubmissionReserved, "original", nil, true,
			SubmissionResult{}, ErrSubmissionUnavailable},
		{"接受记录缺引用", SubmissionAccepted, "", nil, true, SubmissionResult{}, ErrSubmissionUnavailable},
		{"撤权拒绝旧回执", SubmissionAccepted, "original", nil, false, SubmissionResult{}, ErrUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, snapshot, now := testSubmission()
			original := cmd
			if tc.mutate != nil {
				tc.mutate(&original)
			}
			snapshot.Record = &SubmissionRecord{Original: original, Phase: tc.phase, OperationID: tc.operation}
			snapshot.Plan = ApprovedPlan{}
			snapshot.Approval = ApprovalSlotUnknown
			got, err := DecideSubmission(tc.authorized, cmd, snapshot, now)
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("判定 %+v，错误 %v，预期 %+v 和错误 %v", got, err, tc.want, tc.err)
			}
		})
	}
}
