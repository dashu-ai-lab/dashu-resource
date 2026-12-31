package workflowpublication

import (
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

var (
	// ErrSubmissionConflict 表示同键改材料，或同一批准已经被其他键保留。
	// 对外不能由这个错误披露其他键或对应操作 ID。
	ErrSubmissionConflict = specconst.New(specconst.ReplayClash)
	// ErrSubmissionUnavailable 表示当前证据不完整，不能登记或消费批准。
	ErrSubmissionUnavailable = specconst.New(specconst.DependencyDown)
)

// SubmissionKey 来自受信调用方与稳定下游键。绑定 ID 不进入键命名空间，
// 防止换目标或换绑定绕过幂等检查。本用例只处理工作流发布一种命令。
type SubmissionKey struct {
	// Actor 来自真实服务身份和原员工委托，查询前由入口验证当前权限。
	Actor LookupActor
	// Key 沿用 Definition 首次登记的稳定键，不接收客户端的入口幂等键。
	Key string
}

// Submission 保存原提交的不可变材料，用于同键比较。
// InputDigest 独立于定义和清单摘要；批准 ID 不授予任何权限。
type Submission struct {
	Key SubmissionKey
	// Target 包含一份确切的工作流版本、定义摘要、清单摘要及发布目标引用。
	Target LookupTarget
	// BindingID 仍作为原材料比较，不得作为同键再次获得资格的命名空间。
	BindingID string
	// ApprovalID 的唯一消费约束由正式批准所有者及同源受理记录执行。
	ApprovalID string
	// InputDigest 绑定原批准计划输入，不能用另外两份摘要填充。
	InputDigest string
	// ExpectedGeneration 只允许在该绑定代次登记首次意图。
	ExpectedGeneration int64
}

// SubmissionPhase 只表达治理登记状态，不表示发布已经生效。
type SubmissionPhase uint8

const (
	// SubmissionReserved 包括等待消费与消费未确认；二者都不能再次启动首次消费。
	SubmissionReserved SubmissionPhase = iota + 1
	// SubmissionAccepted 仅能由持久受理和同一批准消费都已确认的权威记录产生。
	SubmissionAccepted
	// SubmissionStopped 表示终止且已经证实未受理，不能以换键自动重试。
	SubmissionStopped
)

// SubmissionRecord 是原键对应的持久登记投影，不可由调用者请求构造。
type SubmissionRecord struct {
	// Original 必须读自原登记材料，不能用本次提交脚本或请求重建。
	Original Submission
	Phase    SubmissionPhase
	// OperationID 只在受理和批准消费确认后可用，未知时不携带参考 ID。
	OperationID string
}

// ApprovalSlot 表示在同一个权威快照内针对确切批准的排他占用状态。
// 零值不代表可用；外部批准消费待核对时不能声称 Free。
type ApprovalSlot uint8

const (
	// ApprovalSlotUnknown 包括锁未获得、权威不可用和批准消费结果不明。
	ApprovalSlotUnknown ApprovalSlot = iota
	// ApprovalSlotFree 要求批准没有已登记消费意图，并与原键检查同事务。
	ApprovalSlotFree
	// ApprovalSlotOccupied 保留其他键的已知占用，不透露它的具体值。
	ApprovalSlotOccupied
)

// SubmissionSnapshot 从原键和审批占用的同一权威事务读出。
// 无记录只有在 Authoritative 为真且已锁定准确的 Key 时才可采用；
// 调用方必须在同一事务保护批准槽位，不能把普通查无行标成权威。
type SubmissionSnapshot struct {
	// Key 由实际读取的范围回显，不允许仅把请求原样复制进证据。
	Key SubmissionKey
	// Authoritative 要求快照来自原登记写入口的主权威，而不是缓存或落后副本。
	Authoritative bool
	// Record 必须在有效保留范围内判定存在性；不能仅因清理过就返回 nil。
	Record *SubmissionRecord
	// Approval 只用于首次登记；即使换键，也必须排除同一批准已占用或结果未知。
	Approval ApprovalSlot
	// Plan 供首次登记核对当前状态，不用于重新解释已经存在的旧登记。
	Plan ApprovedPlan
}

// SubmissionStep 是内部下一步，不是 HTTP 响应；只有 ReplayAccepted 可披露治理操作引用。
type SubmissionStep uint8

const (
	// SubmissionWait 是故障或待核对的安全缺省；有错误时不得据此确认任何业务状态。
	SubmissionWait SubmissionStep = iota
	// ReserveFirst 仅指示先落库并占用批准槽位，不能据此直接调用审批消费。
	ReserveFirst
	// ReplayAccepted 不消耗批准且不分配新操作，复用原受理引用。
	ReplayAccepted
	// ReplayStopped 复用已证实的终止，不把当前查询错误解释为终止。
	ReplayStopped
)

// SubmissionResult 是事务内部结果，不直接映射为发布状态或对外 HTTP 回执。
// 若调用方最终未提交事务，不得把 ReserveFirst 暴露为已登记。
type SubmissionResult struct {
	Step SubmissionStep
	// OperationID 只用于当前授权请求的历史受理重放。
	OperationID string
}

// DecideSubmission 在完成当前员工提交授权后解释事务快照。
// 同键重放不重新解析新计划，已知批准或绑定后来过期也不改写历史受理。
// 首次请求和迟到重交都必须经过同一个原键及批准槽位串行化门禁。
// 这里只决定下一步，不写库、不消费批准、不返回发布生效证据。
func DecideSubmission(authorized bool, cmd Submission, snapshot SubmissionSnapshot,
	now time.Time) (SubmissionResult, error) {
	var none SubmissionResult
	if !authorized {
		return none, ErrUnauthorized
	}
	if !validSubmission(cmd) {
		return none, ErrLookupInput
	}
	if !snapshot.Authoritative || snapshot.Key != cmd.Key {
		return none, ErrSubmissionUnavailable
	}
	if snapshot.Record != nil {
		return replaySubmission(cmd, *snapshot.Record)
	}
	if !matchesSubmissionPlan(cmd, snapshot.Plan, now) {
		return none, ErrSubmissionUnavailable
	}
	switch snapshot.Approval {
	case ApprovalSlotFree:
		return SubmissionResult{Step: ReserveFirst}, nil
	case ApprovalSlotOccupied:
		return none, ErrSubmissionConflict
	default:
		return none, ErrSubmissionUnavailable
	}
}

// validSubmission 只校验用途所需材料。不会把请求摘要授予批准权，
// 不使用客户端传入的时间代替权威事务时钟。
func validSubmission(c Submission) bool {
	a, t := c.Key.Actor, c.Target
	return validParts(a.Service, a.Employee, a.Tenant, a.Environment, c.Key.Key,
		t.ReleaseTargetRef, t.WorkflowID, t.VersionID, c.BindingID, c.ApprovalID) &&
		planDigest.MatchString(t.DefinitionDigest) && planDigest.MatchString(t.ManifestDigest) &&
		planDigest.MatchString(c.InputDigest) && c.ExpectedGeneration >= 0
}

// matchesSubmissionPlan 必须逐项命中持久原计划及当前批准状态。
// 目标、绑定、代次或审批输入变动时，不为原意图寻找替代计划。
func matchesSubmissionPlan(c Submission, p ApprovedPlan, now time.Time) bool {
	return p.Actor == c.Key.Actor && p.Target == c.Target && p.BindingID == c.BindingID &&
		p.ApprovalID == c.ApprovalID && p.InputDigest == c.InputDigest &&
		p.ExpectedGeneration == c.ExpectedGeneration && p.usable(now)
}

// replaySubmission 先核对实际键，再判断同键的原材料是否改变。
// 记录内部矛盾时只返回不可判定，不能据此登记或泄露操作引用。
func replaySubmission(c Submission, r SubmissionRecord) (SubmissionResult, error) {
	var none SubmissionResult
	if r.Original.Key != c.Key || !validSubmission(r.Original) {
		return none, ErrSubmissionUnavailable
	}
	if r.Original != c {
		return none, ErrSubmissionConflict
	}
	switch r.Phase {
	case SubmissionReserved:
		if r.OperationID == "" {
			return none, nil
		}
	case SubmissionAccepted:
		if validParts(r.OperationID) {
			return SubmissionResult{Step: ReplayAccepted, OperationID: r.OperationID}, nil
		}
	case SubmissionStopped:
		if r.OperationID == "" {
			return SubmissionResult{Step: ReplayStopped}, nil
		}
	}
	return none, ErrSubmissionUnavailable
}
