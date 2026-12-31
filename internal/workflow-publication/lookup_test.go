package workflowpublication

import (
	"errors"
	"testing"
	"time"
)

func TestDecideLookupRecord(t *testing.T) {
	type scenario struct {
		name   string
		change func(*Evidence)
		want   Result
		err    error
	}
	unknown := Result{Decision: Unknown}
	tests := []scenario{
		{"受理且消费", func(e *Evidence) { e.Record, e.OperationID = AcceptedAndConsumed, "op-1" },
			Result{Decision: Accepted, OperationID: "op-1"}, nil},
		{"终止", func(e *Evidence) { e.Record = TerminalNonAcceptance }, Result{Decision: NotAccepted}, nil},
		{"明确终止但有操作引用", func(e *Evidence) { e.Record, e.OperationID = TerminalNonAcceptance, "op-1" },
			unknown, nil},
		{"受理但没有引用", func(e *Evidence) { e.Record = AcceptedAndConsumed }, unknown, nil},
		{"受理但引用为空白", func(e *Evidence) { e.Record, e.OperationID = AcceptedAndConsumed, " " },
			unknown, nil},
		{"仅查无记录或消费待核", func(e *Evidence) { e.Record = Unverified }, unknown, nil},
		{"未识别的登记状态", func(e *Evidence) { e.Record = Record(255) }, unknown, nil},
		{"未登记但有操作引用", func(e *Evidence) { e.OperationID = "op-1" }, unknown, nil},
		{"副本不能证明未登记", func(e *Evidence) { e.Authoritative = false }, unknown, nil},
		{"副本不能披露操作引用", func(e *Evidence) {
			e.Authoritative, e.Record, e.OperationID = false, AcceptedAndConsumed, "op-1"
		}, unknown, nil},
		{"目标不匹配", func(e *Evidence) { e.TargetMatched = false }, unknown, ErrTargetMismatch},
		{"未授权优先于目标不匹配", func(e *Evidence) {
			e.Authorized, e.TargetMatched = false, false
			e.Record, e.OperationID = AcceptedAndConsumed, "op-1"
		}, unknown, ErrUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := completeEvidence()
			tt.change(&e)
			got, err := DecideLookup(e)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("DecideLookup() = (%+v, %v), want (%+v, %v)", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestDecideLookupHistory(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Evidence)
		want   Decision
	}{
		{"完整覆盖", func(e *Evidence) {}, Absent},
		{"覆盖起点等于最早可受理时间", func(e *Evidence) { e.CoveredFrom = e.FirstEligibleAt }, Absent},
		{"清理越过锚点", func(e *Evidence) { e.CoveredFrom = e.FirstEligibleAt.Add(time.Nanosecond) }, Unknown},
		{"历史中间有断档", func(e *Evidence) { e.ContinuousHistory = false }, Unknown},
		{"快照落后于查证", func(e *Evidence) { e.CoveredThrough = e.CheckedAt.Add(-time.Nanosecond) }, Unknown},
		{"排除未来覆盖", func(e *Evidence) { e.CoveredThrough = e.CheckedAt.Add(time.Nanosecond) }, Unknown},
		{"计划还不可受理", func(e *Evidence) { e.FirstEligibleAt = e.CheckedAt.Add(time.Nanosecond) }, Unknown},
		{"缺少计划锚点", func(e *Evidence) { e.FirstEligibleAt = time.Time{} }, Unknown},
		{"缺少覆盖下界", func(e *Evidence) { e.CoveredFrom = time.Time{} }, Unknown},
		{"缺少覆盖上界", func(e *Evidence) { e.CoveredThrough = time.Time{} }, Unknown},
		{"缺少查证时刻", func(e *Evidence) { e.CheckedAt = time.Time{} }, Unknown},
		{"缺少查证截止", func(e *Evidence) { e.LookupUntil = time.Time{} }, Unknown},
		{"恰好到达截止", func(e *Evidence) { e.LookupUntil = e.CheckedAt }, Unknown},
		{"查证窗口已过", func(e *Evidence) { e.LookupUntil = e.CheckedAt.Add(-time.Second) }, Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := completeEvidence()
			tt.change(&e)
			got, err := DecideLookup(e)
			if want := (Result{Decision: tt.want}); got != want || err != nil {
				t.Fatalf("DecideLookup() = (%+v, %v), want (%+v, nil)", got, err, want)
			}
		})
	}
}

// completeEvidence 模拟同一权威快照；每个用例只移除或改变相关证据。
func completeEvidence() Evidence {
	checked := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	return Evidence{
		Authorized: true, TargetMatched: true, Authoritative: true,
		Record: NoRegistrationAndNoPendingConsumption, ContinuousHistory: true,
		FirstEligibleAt: checked.Add(-time.Hour), CoveredFrom: checked.Add(-2 * time.Hour),
		CoveredThrough: checked, CheckedAt: checked, LookupUntil: checked.Add(time.Hour),
	}
}
