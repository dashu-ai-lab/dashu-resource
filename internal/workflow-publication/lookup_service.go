package workflowpublication

import (
	"context"
	"errors"
	"strings"
	"unicode"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

var (
	// ErrLookupInput 表示命令材料不完整，不代表任何操作存在或不存在。
	ErrLookupInput = specconst.New(specconst.InvalidFormat)
	// ErrLookupUnavailable 不向上游暴露授权或持久化适配器的内部错误。
	ErrLookupUnavailable = specconst.New(specconst.DependencyDown)
)

// LookupActor 是身份适配层从受信上下文提取的稳定标识，不含令牌，也不能从正文构造。
// 属性不等于授权；每次查证都必须由权限权威重新检验服务和原员工委托。
type LookupActor struct {
	Service, Employee, Tenant, Environment string
}

// LookupTarget 是原发布意图的材料；目标引用应绑定不可变批准修订。
// 摘要是比对材料，不替代治理批准计划的 input_digest。
type LookupTarget struct {
	ReleaseTargetRef, WorkflowID, VersionID string
	DefinitionDigest, ManifestDigest        string
}

// LookupCommand 仅承载原键和目标材料。作用域和发起人由独立身份上下文提供。
type LookupCommand struct {
	Key    string
	Target LookupTarget
}

// LookupBinding 是一致性快照必须回证的完整查证上下文。
// 即使确无记录，适配器也应先核实该范围和目标，而不是简单回显请求材料。
type LookupBinding struct {
	Actor   LookupActor
	Command LookupCommand
}

// LookupAuthorizer 只检查查证动作，不得将查证许可复用为提交权限。
// 明确无权返回 ErrUnauthorized；故障返回其他错误，不允许默认放行。
type LookupAuthorizer interface {
	AuthorizeLookup(context.Context, LookupActor, LookupTarget) error
}

// LookupSnapshot 同时携带实际查证范围和领域证据，不能来自 HTTP 请求。
// Evidence.Authorized 由应用层设定，TargetMatched 仍由快照来源证明。
type LookupSnapshot struct {
	Binding  LookupBinding
	Evidence Evidence
}

// LookupSnapshotReader 必须依照绑定读同一权威快照，不拆读登记、消费与清理水位。
// 无法证明缺失时返回不确定证据，不能把查无行或过期转换为可重交。
type LookupSnapshotReader interface {
	ReadLookup(context.Context, LookupBinding) (LookupSnapshot, error)
}

// LookupService 只读取查证状态；不修改批准、发布操作或环境状态。
type LookupService struct {
	authority LookupAuthorizer
	reader    LookupSnapshotReader
}

// NewLookupService 只装配显式端口，无默认认证或存储；零值不能执行查证。
func NewLookupService(authority LookupAuthorizer, reader LookupSnapshotReader) LookupService {
	return LookupService{authority: authority, reader: reader}
}

// Lookup 先验权，再读取同一绑定的证据；失败分支都不返回操作引用。
// 重新提交仍是独立写操作，必须由该入口重新授权和防重。
func (s LookupService) Lookup(ctx context.Context, actor LookupActor, cmd LookupCommand) (Result, error) {
	unknown := Result{Decision: Unknown}
	if s.authority == nil || s.reader == nil || ctx.Err() != nil {
		return unknown, ErrLookupUnavailable
	}
	if !validParts(actor.Service, actor.Employee, actor.Tenant, actor.Environment) {
		return unknown, ErrUnauthorized
	}
	t := cmd.Target
	if !validParts(cmd.Key, t.ReleaseTargetRef, t.WorkflowID, t.VersionID, t.DefinitionDigest, t.ManifestDigest) {
		return unknown, ErrLookupInput
	}
	if err := s.authority.AuthorizeLookup(ctx, actor, t); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return unknown, ErrUnauthorized
		}
		return unknown, ErrLookupUnavailable
	}
	if ctx.Err() != nil {
		return unknown, ErrLookupUnavailable
	}
	binding := LookupBinding{Actor: actor, Command: cmd}
	snapshot, err := s.reader.ReadLookup(ctx, binding)
	if err != nil || ctx.Err() != nil {
		return unknown, ErrLookupUnavailable
	}

	// 即使读端返回了其他作用域的有效操作，或仅凭输入回显了目标，也不能披露结果。
	e := snapshot.Evidence
	e.TargetMatched = e.TargetMatched && snapshot.Binding == binding
	e.Authorized = true
	return DecideLookup(e)
}

// validParts 拒绝会被隐式修剪或影响日志／传输边界的标识，不改写幂等键材料。
// 字段类型和长度由未来 HTTP 契约入口限制；这里不另造一个线规。
func validParts(parts ...string) bool {
	for _, p := range parts {
		if p == "" || strings.TrimSpace(p) != p || strings.IndexFunc(p, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}
