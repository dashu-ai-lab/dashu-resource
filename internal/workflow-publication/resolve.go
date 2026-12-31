package workflowpublication

import (
	"context"
	"errors"
	"regexp"
	"time"
)

// ResolveAuthorizer 只授权读取批准计划，不能借解析执行批准消费或改变绑定。
type ResolveAuthorizer interface {
	AuthorizeResolve(context.Context, LookupActor, LookupTarget) error
}

// ApprovedPlan 是治理拥有者的不可变计划与当前可受理事实。
// Target 必须由真实计划恢复，而非直接回显请求；批准与计划代次均独立于定义摘要。
type ApprovedPlan struct {
	Target                             LookupTarget
	Actor                              LookupActor
	BindingID, ApprovalID, InputDigest string
	ExpectedGeneration                 int64
	CurrentGeneration                  int64
	EligibleAt, ExpiresAt              time.Time
	Approved                           bool
}

// PlanReader 在治理权威处核对计划修订、批准状态及绑定代次。
// 不允许由 Definition 或 HTTP 请求构造 ApprovedPlan；外部审批未知时返回不可用。
type PlanReader interface {
	ReadApprovedPlan(context.Context, LookupActor, LookupTarget) (ApprovedPlan, error)
}

// ResolveService 只读计划；提交入口仍需独立验权、登记原键并消费批准。
// 时钟显式注入，便于验证批准在边界时刻失效的行为。
type ResolveService struct {
	authority ResolveAuthorizer
	reader    PlanReader
	now       func() time.Time
}

func NewResolveService(a ResolveAuthorizer, r PlanReader, now func() time.Time) ResolveService {
	return ResolveService{a, r, now}
}

var planDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// Resolve 先验权，再读取实际计划并校验与原员工、目标、当前代次和时间窗口的绑定。
// 无法证明任何一项时不返回批准标识或计划材料，以免后续提交错用审批。
func (s ResolveService) Resolve(ctx context.Context, actor LookupActor, target LookupTarget) (ApprovedPlan, error) {
	var none ApprovedPlan
	if s.authority == nil || s.reader == nil || s.now == nil || ctx.Err() != nil {
		return none, ErrLookupUnavailable
	}
	if !validParts(actor.Service, actor.Employee, actor.Tenant, actor.Environment) {
		return none, ErrUnauthorized
	}
	if !validParts(target.ReleaseTargetRef, target.WorkflowID, target.VersionID) ||
		!planDigest.MatchString(target.DefinitionDigest) || !planDigest.MatchString(target.ManifestDigest) {
		return none, ErrLookupInput
	}
	if err := s.authority.AuthorizeResolve(ctx, actor, target); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return none, ErrUnauthorized
		}
		return none, ErrLookupUnavailable
	}
	if ctx.Err() != nil {
		return none, ErrLookupUnavailable
	}
	plan, err := s.reader.ReadApprovedPlan(ctx, actor, target)
	if err != nil || ctx.Err() != nil {
		return none, ErrLookupUnavailable
	}
	if plan.Actor != actor || plan.Target != target {
		return none, ErrTargetMismatch
	}
	if !plan.usable(s.now()) {
		return none, ErrLookupUnavailable
	}
	return plan, nil
}

// usable 判断计划能否用于构造提交材料；不是对未来时刻批准状态的保证。
func (p ApprovedPlan) usable(now time.Time) bool {
	return p.Approved && validParts(p.BindingID, p.ApprovalID) && planDigest.MatchString(p.InputDigest) &&
		p.ExpectedGeneration >= 0 && p.ExpectedGeneration == p.CurrentGeneration &&
		!p.EligibleAt.IsZero() && !p.ExpiresAt.IsZero() && !now.IsZero() &&
		!now.Before(p.EligibleAt) && now.Before(p.ExpiresAt)
}
