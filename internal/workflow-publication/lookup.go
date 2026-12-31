// Package workflowpublication 实现工作流发布查证的隔离领域规则，不提供对外接口。
package workflowpublication

import (
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// Decision 是待评审的内部判定，不承诺 HTTP 线规或生产授权模型。
type Decision string

const (
	Unknown     Decision = "UNKNOWN"
	Accepted    Decision = "ACCEPTED"
	NotAccepted Decision = "NOT_ACCEPTED"
	Absent      Decision = "ABSENT"
)

// Record 是治理端对同一原键的登记与审批消费给出的组合证据，而非一次查询的行数。
// 零值不是未登记：查询不完整、待核对消费、冲突和非法取值均不能指导重交。
type Record uint8

const (
	Unverified Record = iota
	AcceptedAndConsumed
	TerminalNonAcceptance
	NoRegistrationAndNoPendingConsumption
)

var (
	// ErrUnauthorized 优先返回，防止未授权调用方通过错误区分目标或原键是否存在。
	ErrUnauthorized = specconst.New(specconst.Unauthorized)
	// ErrTargetMismatch 表示无法确认原键与不可变目标材料绑定，不能转换成 ABSENT。
	ErrTargetMismatch = specconst.New(specconst.Invalid)
)

// Evidence 只能由治理侧授权、目标及存储适配层构造，不能从请求反序列化。
// 权威快照需一致读取登记和审批消费；历史范围不能用缓存时间或客户端时钟推断。
type Evidence struct {
	Authorized    bool
	TargetMatched bool
	Authoritative bool
	Record        Record
	OperationID   string

	// 只有 ABSENT 需要连续且完整的历史；点状快照和发生断档的区间都不能证明缺失。
	ContinuousHistory bool
	FirstEligibleAt   time.Time
	CoveredFrom       time.Time
	CoveredThrough    time.Time
	CheckedAt         time.Time
	// LookupUntil 是该不可变计划权威公布的查证截止；零值或到期均不能证明可重交。
	LookupUntil time.Time
}

// Result 仅在证实已受理且批准已消费时披露操作引用；它不代表环境已经生效。
type Result struct {
	Decision    Decision
	OperationID string
}

// DecideLookup 先核对权限和绑定，再解释权威证据。
// 即便证实未登记，写入口仍必须复核批准有效性并串行化首次请求与重交。
func DecideLookup(e Evidence) (Result, error) {
	unknown := Result{Decision: Unknown}
	if !e.Authorized {
		return unknown, ErrUnauthorized
	}
	if !e.TargetMatched {
		return unknown, ErrTargetMismatch
	}
	if !e.Authoritative {
		return unknown, nil
	}

	// 相互矛盾的证据降为未知；未受理或无登记时不允许附带操作引用。
	switch e.Record {
	case AcceptedAndConsumed:
		if strings.TrimSpace(e.OperationID) != "" && strings.TrimSpace(e.OperationID) == e.OperationID {
			return Result{Decision: Accepted, OperationID: e.OperationID}, nil
		}
	case TerminalNonAcceptance:
		if e.OperationID == "" {
			return Result{Decision: NotAccepted}, nil
		}
	case NoRegistrationAndNoPendingConsumption:
		if e.OperationID == "" && coversLookup(e) {
			return Result{Decision: Absent}, nil
		}
	}
	return unknown, nil
}

// coversLookup 按闭区间检查从计划最早可受理时间至本次查证是否始终可查。
// 零时间表示证据缺失；截至未来的覆盖不是本次查证已看到的权威快照。
func coversLookup(e Evidence) bool {
	return e.ContinuousHistory && !e.FirstEligibleAt.IsZero() && !e.CheckedAt.IsZero() &&
		!e.CoveredFrom.IsZero() && !e.CoveredThrough.IsZero() && !e.FirstEligibleAt.After(e.CheckedAt) &&
		!e.CoveredFrom.After(e.FirstEligibleAt) && e.CoveredThrough.Equal(e.CheckedAt) &&
		!e.LookupUntil.IsZero() && e.CheckedAt.Before(e.LookupUntil)
}
