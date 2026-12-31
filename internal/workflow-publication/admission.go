package workflowpublication

// 本文件实现工作流 PUBLISH 交接与生效准入的机制层判定，证据等级为「模拟」。
// 工作流发布只接 Definition 从原材料及原 operation_id 交接至内部
// startPublication 的请求；本域持久受理不是发布域受理。
// 新建、恢复或更换工作流生效绑定须确认同一动作、绑定、操作、版本
// 与双摘要的当前 OPEN，关闭准入由 Definition 经 ADMISSION_OUTCOME
// 验证原证据后完成；门禁关闭本身不作普通入口确认证据。
// checkWorkflowPublicationAuthority 的权威读回分两类：
// LIFECYCLE 证明动作、绑定、操作、版本与双摘要仍属同一发布意图，
// ADMISSION_OUTCOME 证明当前准入为 OPEN 或 CLOSED。
// 两者必须来自同一权威视图，任一缺位、非权威或坐标不符即失败关闭，
// 不从缓存、历史快照、客户端自报值或管理接口读回推导准入。
// 交接结果未知或 Definition 操作 ID 已存在时，
// 以原下游键、原目标和固定材料经 lookupWorkflowPublicationOperation
// 查证，不增路由、不重交；仅在严格 ABSENT 条件下同键同参重交。
// 严格 ABSENT 要求连续且完整的历史覆盖、权威快照与未到期查证截止，
// 点状快照、断档区间、待核对消费、冲突与非法取值都不能指导重交。
// 多目标按 workflow_id 升序登记时任一准入未获当前 OPEN 即不部分生效、
// 不切换指针；不把部分许可缩小成较小的覆盖范围。
// 本域 202 只表示本域已受理交接，不写成发布域受理或环境生效；
// 生效仍由发布域的指针提交与普通入口确认证据证明。
// 拒绝码仍由 internal/platform/specconst 单一设施提供，
// 本文件不构造裸 error、不拼装 HTTP 响应、不新造六位编号。
// 授权与准入不可核验时按已登记依赖错误失败关闭，
// 无正向许可缓存，令牌、密钥引用与探测凭证不进日志或追踪属性。
// 与总体方案、资源技术方案、API 主分册、发布模块附件和 02–07 规范
// 的差异只登记不改写；静态用例不作责任域联签、真实联验或生产放行证据。
// 缺真实组件夹具与同条件复测按开发线台账单列阻塞，
// 台账保持 GATE_PENDING，归档不解除门禁。

import (
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 权威读回来源、准入状态与交接动作，不新增公开状态枚举。
	authorityLifecycle = "LIFECYCLE"
	// 权威准入Outcome，固定取值，口径以正式文档为准
	authorityAdmissionOutcome = "ADMISSION_OUTCOME"
	// 准入Open，固定取值，口径以正式文档为准
	admissionOpen = "OPEN"
	// 准入Closed，固定取值，口径以正式文档为准
	admissionClosed = "CLOSED"
	// handoff动作，固定取值，口径以正式文档为准
	handoffAction = "PUBLISH"
	// 本机已受理，固定取值，口径以正式文档为准
	localAccepted = "ACCEPTED"
)

// AuthorityReadback 是同一权威视图内的一类读回，不能由请求正文构造。
type AuthorityReadback struct {
	// 来源，标识，取自可信上下文或原命令
	Source string
	// 准入，标识，取自可信上下文或原命令
	Admission string
	// 动作，标识，取自可信上下文或原命令
	Action string
	// 操作标识，标识，取自可信上下文或原命令
	OperationID string
	// 绑定标识，标识，取自可信上下文或原命令
	BindingID string
	// 版本标识，标识，取自可信上下文或原命令
	VersionID string
	// 定义摘要，标识，取自可信上下文或原命令
	DefinitionDigest string
	// 清单摘要，标识，取自可信上下文或原命令
	ManifestDigest string
	// 权威，判定项，按当前权威事实取值
	Authoritative bool
}

// CheckWorkflowPublicationAuthority 核对 LIFECYCLE 与 ADMISSION_OUTCOME
// 是否证明同一动作、绑定、操作、版本与双摘要的当前 OPEN。
func CheckWorkflowPublicationAuthority(readbacks []AuthorityReadback, action, operationID,
	bindingID, versionID, definition, manifest string) error {
	lifecycle, outcome, err := splitAuthority(readbacks)
	if err != nil {
		return err
	}
	if lifecycle.Action != handoffAction || action != handoffAction ||
		lifecycle.OperationID != operationID || lifecycle.BindingID != bindingID ||
		lifecycle.VersionID != versionID || lifecycle.DefinitionDigest != definition ||
		lifecycle.ManifestDigest != manifest {
		return specconst.New(specconst.Invalid)
	}
	if outcome.Admission != admissionOpen {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// splitAuthority 要求两类权威读回各恰一份且均来自权威视图。
func splitAuthority(readbacks []AuthorityReadback) (AuthorityReadback, AuthorityReadback, error) {
	var lifecycle, outcome AuthorityReadback
	seenLifecycle, seenOutcome := false, false
	for _, readback := range readbacks {
		if !readback.Authoritative {
			return lifecycle, outcome, specconst.New(specconst.DependencyDown)
		}
		switch readback.Source {
		case authorityLifecycle:
			if seenLifecycle {
				return lifecycle, outcome, specconst.New(specconst.DependencyDown)
			}
			lifecycle, seenLifecycle = readback, true
		case authorityAdmissionOutcome:
			if seenOutcome {
				return lifecycle, outcome, specconst.New(specconst.DependencyDown)
			}
			outcome, seenOutcome = readback, true
		default:
			return lifecycle, outcome, specconst.New(specconst.DependencyDown)
		}
	}
	if !seenLifecycle || !seenOutcome {
		return lifecycle, outcome, specconst.New(specconst.DependencyDown)
	}
	return lifecycle, outcome, nil
}

// WorkflowPublicationAdmission 只按 ADMISSION_OUTCOME 权威读回给出准入状态。
func WorkflowPublicationAdmission(readbacks []AuthorityReadback) (string, error) {
	_, outcome, err := splitAuthority(readbacks)
	if err != nil {
		return "", err
	}
	if outcome.Admission != admissionOpen && outcome.Admission != admissionClosed {
		return "", specconst.New(specconst.DependencyDown)
	}
	return outcome.Admission, nil
}

// MultiTargetAdmission 要求按 workflow_id 升序的每个目标均为当前 OPEN。
func MultiTargetAdmission(states []string) error {
	for _, state := range states {
		if state != admissionOpen {
			return specconst.New(specconst.Forbidden)
		}
	}
	return nil
}

// HandoffUnknownAllowsResubmit 只在严格 ABSENT 时允许同键同参重交。
func HandoffUnknownAllowsResubmit(e Evidence) (bool, error) {
	result, err := DecideLookup(e)
	if err != nil {
		return false, err
	}
	return result.Decision == Absent, nil
}

// LookupUsesOriginalDownstreamKey 拒绝换键查证，交接查证不新增路由。
func LookupUsesOriginalDownstreamKey(key, readKey string) error {
	if key == "" || key != readKey {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// LocalAcceptedIsDomainAcceptance 明确本域 202 不是发布域受理或生效。
func LocalAcceptedIsDomainAcceptance(status string) bool {
	// 本域受理状态只描述交接，不推导发布域结论。
	_ = status
	return false
}
