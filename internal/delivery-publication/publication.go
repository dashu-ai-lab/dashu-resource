// Package deliverypublication 承载发布域受理、恢复、目标读回与生效门禁的机制层投影。
// 本实现只覆盖开发线「模拟」级不变量，不冒充真实组件集成、
// 隔离端到端或正式验收证据；真实持久化由 cp_delivery 的 5 张基线表承接。
// 发布域与资源目录各自独立库、连接、最小权限角色与本域事务，
// 无跨库外键、联表、共享写账号或跨域事务；域外只保存稳定引用。
// 登记、封存、审批、受理、生效分别确认：预览只读，送审封存适用绑定草稿，
// 批准绑定唯一原操作，AUTHORIZING 到 QUEUED 才回 202，
// 实际生效只由指针与必需入口确认结果证明，草稿与审批通过都不冒充生效。
// 三类标识互不替换：资源版本标识内容，绑定版本标识目标配置修订，
// 发布代次校验并发变化；用版本充当 expected_generation 一律拒绝。
// 以下逐条登记 RDP-01 至 RDP-07 与 RDP-04 恢复边界，避免把机制写成权威结论。
// RDP-01：按租户、环境、引擎与泳道维护绑定及不可变绑定版本；
// 预览是不送幂等键的只读 POST，只展示计划摘要、目标及当前代次。
// 预览不建审批、不封存绑定草稿、不发布；过期后须重算并人工确认。
// RDP-02：首次送审校验预览摘要、代次约束与 input_digest，
// 以自身幂等键封存适用绑定草稿并返回唯一原审批对象。
// 同键重放先验权再查原结果，同键同参返回原审批对象，
// 同键异参 409002，不另建绑定封存命令或重复申请。
// 审批权威按当前关系与权限裁决，任一有权且非申请人的负责人批准即通过，
// 批准绑定唯一原操作，不重复派发、不迁移旧批准。
// RDP-03：授权发布人核对 77／77A 授权读回原材料后明确触发；
// 先验权、查原操作，首次登记 AUTHORIZING 并绑定批准，
// 确认消费、复核门禁并持久进入 QUEUED 才返回 202。
// 消费结果未知留 AUTHORIZING 且 504001 禁止下发，
// 重启后按原操作与批准关联恢复，不重复消费批准。
// 批准失效、办理资格变化或计划实质变化时重新核验并重新送审。
// 202 的 Location 只指权威操作查询，不指环境生效或目标写入结果。
// RDP-04：操作表作为持久工作清单，后台扫描 AUTHORIZING、
// QUEUED 及超租约未决操作；领取时条件写租约并递增执行代次。
// 续约、逐目标回执与激活均检查该代次，旧执行者不得提交结果。
// 逐目标副作用意图在调用前持久写入，稳定目标键由原操作、
// 目标与动作确定；目标已应用则补记回执，确认未应用且仍获准才补发。
// 自动查证预算耗尽或目标不具备按键去重与可验证条件写时
// 告警转人工对账，不自动补发、不改成成功、不新建操作。
// RDP-05：分目标保存期望摘要与实际读回，仅写入型目标存写回执；
// 只读引用核验失败或结果未知同样阻止激活，不得改记为「不涉及」。
// 读回不符、超时或未知均不切生效指针，按原操作与目标键查证，
// 未知不回拨、不重发；不能以缺少写回执替代实际读回。
// §6.1 R-S3 的只读不可变目标零写入但必须有与锁定引用一致的实际读回，
// 目标侧调用轨迹须显示无创建副本、配置写入与写回执。
// RDP-06：需要写入的目标先使用隔离候选版本、路由、命名空间
// 或只供受信探测访问的入口，不覆盖当前运行端点、不加入默认流量。
// 候选写入后普通流量继续使用仍获准的旧生效绑定；
// 旧绑定被阻断、权限未知或不存在时拒绝，错泳道不回退默认目标。
// 激活以绑定范围、预期代次与当前阻断状态为本域条件，
// 复核授权、批准和读回证据后一次条件提交生效指针。
// 探测回执到达前发生停用或代次推进时迟到回执不切指针。
// RDP-07：操作记录分别保留候选证据、指针提交及普通入口实际确认，
// 以预先确定的必需入口集合及覆盖凭据为准。
// 仅当全部必需普通入口确认同一次操作与新代次、且成功裁决时
// 生效指针、阻断修订与适用门禁仍一致，才写 SUCCEEDED。
// 部分确认、超时或成功裁决前新增阻断均保持 RECONCILING 或拒绝，
// 不重发、不自动回拨、不临时缩小覆盖范围。
// activation_evidence 四类回执只作 §6 私有候选分组，
// 不新增正式公开状态枚举；指针回执不冒充普通入口回执。
// 以下登记失败语义与错误码归类，异常同时带已登记码与可安全展示描述。
// 校验不符、预览过期与计划变化按 Conflict 拒绝，
// 消费或读回未知按 UpstreamTimeout，权威不可用按 DependencyDown，
// 越权与阻断按 Forbidden，同键异参按 ReplayClash。
// 传输层只做取码映射，本包不拼装响应、不生成第二套码表、不写日志。
// 步骤名与调用轨迹只用于开发线断言，不是真实目标侧调用证据；
// 候选证据、指针提交与入口确认三类证据互不替代。
// 缺真实组件夹具、arm64 原生同条件复测与责任域联签单列为阻塞，
// 台账保持 GATE_PENDING，静态校验与 openspec validate --strict 不提级。
// 与正式技术方案、API 主分册、三份附件和 02–07 规范的差异只登记不改写，
// 归档不解除门禁，6 个增量规格不并入 openspec/specs/ 主规格。

package deliverypublication

import (
	"strings"
	"sync"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 三类标识与阶段、路径常量，避免业务语义字面量散落。
	operationsPath = "/internal/v1/operations/"
	// 审批路径，固定取值，口径以正式文档为准
	approvalPath = "/internal/v1/approvals/"
	// 步骤预览，固定取值，口径以正式文档为准
	stepPreview = "previewPlan"
	// 步骤封存初稿，固定取值，口径以正式文档为准
	stepSealDraft = "sealBindingDraft"
	// 步骤Submit，固定取值，口径以正式文档为准
	stepSubmit = "submitPlan"
	// 步骤Start操作，固定取值，口径以正式文档为准
	stepStartOperation = "startPublication"
	// 步骤候选写入，固定取值，口径以正式文档为准
	stepCandidateWrite = "writeCandidate"
	// 步骤生效指针Commit，固定取值，口径以正式文档为准
	stepPointerCommit = "commitPointer"
	// 步骤人工告警，固定取值，口径以正式文档为准
	stepManualAlert = "manualReconciliation"
	// default泳道，固定取值，口径以正式文档为准
	defaultLane = "default"
	// 探测泳道，固定取值，口径以正式文档为准
	probeLane = "canary"
	// 证据分组与恢复动作，均不新增正式公开状态枚举。
	EvidenceCandidate = "CANDIDATE"
	// 证据生效指针，固定取值，口径以正式文档为准
	EvidencePointer = "POINTER"
	// 证据入口，固定取值，口径以正式文档为准
	EvidenceEntry = "ENTRY"
	// 动作Resupply，固定取值，口径以正式文档为准
	actionResupply = "RESUPPLY"
	// 动作回执，固定取值，口径以正式文档为准
	actionReceipt = "SUPPLEMENT_RECEIPT"
	// 动作对账，固定取值，口径以正式文档为准
	actionReconcile = "RECONCILING"
	// 动作人工，固定取值，口径以正式文档为准
	actionManual = "MANUAL"
	// 目标类型与准入状态由调用方给出，不从请求正文自报。
	TargetWritable = "WRITABLE"
	// 目标读Only，固定取值，口径以正式文档为准
	TargetReadOnly = "READ_ONLY"
)

// BindingIdentity 固定三类标识的边界：版本不得充当发布代次。
type BindingIdentity struct {
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 引擎，标识，取自可信上下文或原命令
	Engine string
	// 泳道，标识，取自可信上下文或原命令
	Lane string
	// 绑定标识，标识，取自可信上下文或原命令
	BindingID string
	// 绑定版本标识，标识，取自可信上下文或原命令
	BindingVersionID string
	// 资源版本标识，标识，取自可信上下文或原命令
	ResourceVersionID string
	// 代次，数值，用于代次或计数判定
	Generation int64
}

// VerifyIdentityKinds 拒绝版本串用、代次缺失或绑定坐标不完整。
func VerifyIdentityKinds(id BindingIdentity) error {
	if id.Tenant == "" || id.Environment == "" || id.Engine == "" || id.Lane == "" ||
		id.BindingID == "" || id.BindingVersionID == "" || id.ResourceVersionID == "" {
		return specconst.New(specconst.Invalid)
	}
	if id.Generation <= 0 || id.BindingVersionID == id.ResourceVersionID {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// PreviewRequest 是一次只读预览的当前代次与摘要，不携带幂等键。
type PreviewRequest struct {
	// 绑定标识，标识，取自可信上下文或原命令
	BindingID string
	// 计划摘要，标识，取自可信上下文或原命令
	PlanDigest string
	// 目标集合，集合，按本域事务边界维护
	Targets []string
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 过期，判定项，按当前权威事实取值
	Expired bool
	// 确认，判定项，按当前权威事实取值
	Confirmed bool
}

// PreviewResult 只展示计划摘要、目标及当前代次，副作用恒为零。
type PreviewResult struct {
	// 摘要，标识，取自可信上下文或原命令
	Digest string
	// 目标集合，集合，按本域事务边界维护
	Targets []string
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 侧副作用，数值，用于代次或计数判定
	SideEffects int
	// Recompute必需，判定项，按当前权威事实取值
	RecomputeRequired bool
}

// Preview 是只读 POST：不建审批、不封存绑定草稿、不发布。
// 预览过期只返回重算要求，人工确认前不继续送审。
func Preview(id BindingIdentity, req PreviewRequest) (PreviewResult, error) {
	if err := VerifyIdentityKinds(id); err != nil {
		return PreviewResult{}, err
	}
	if id.BindingID != req.BindingID || id.Generation != req.Generation {
		return PreviewResult{}, specconst.New(specconst.Conflict)
	}
	out := PreviewResult{Digest: req.PlanDigest,
		Targets: append([]string(nil), req.Targets...), Generation: req.Generation}
	if req.Expired {
		out.RecomputeRequired = true
		return out, specconst.New(specconst.Conflict)
	}
	return out, nil
}

// FirstSubmission 是首次送审原命令，摘要与代次须与预览一致。
type FirstSubmission struct {
	// 键，登记项，按本域不变式维护
	Key command.Key
	// 身份，登记项，按本域不变式维护
	Identity BindingIdentity
	// 预览摘要，标识，取自可信上下文或原命令
	PreviewDigest string
	// 输入摘要，标识，取自可信上下文或原命令
	InputDigest string
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 审批标识，标识，取自可信上下文或原命令
	ApprovalID string
	// 过期，判定项，按当前权威事实取值
	Expired bool
	// 计划Changed，判定项，按当前权威事实取值
	PlanChanged bool
}

// Publication 串行裁决首次送审、触发、指针提交与恢复，锁只保护进程内投影。
type Publication struct {
	// 互斥锁，登记项，按本域不变式维护
	mu sync.Mutex
	// 台账，集合，按本域事务边界维护
	ledger *command.Ledger
	// 观测步骤，集合，按本域事务边界维护
	steps []string
	// 已封存Drafts，集合，按本域事务边界维护
	sealedDrafts map[string]bool
	// 生效指针，标识，取自可信上下文或原命令
	pointer string
	// 代次，数值，用于代次或计数判定
	generation int64
	// 阻断，判定项，按当前权威事实取值
	blocked bool
}

// NewPublication 建立空发布台账，不加载 fixture 或历史成功结论。
func NewPublication() *Publication {
	return &Publication{ledger: command.NewLedger(),
		sealedDrafts: make(map[string]bool)}
}

// Steps 返回机制层观测步骤副本，供表驱动用例核对零副作用与写入次数。
func (p *Publication) Steps() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.steps...)
}

// SubmitFirst 校验预览摘要、代次与输入摘要，并以自身幂等键封存绑定草稿。
// 同键重放先查原结果，不另建绑定封存命令，同键异参按 409002 拒绝。
func (p *Publication) SubmitFirst(cmd FirstSubmission) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := VerifyIdentityKinds(cmd.Identity); err != nil {
		return "", err
	}
	if cmd.Identity.Generation != cmd.Generation || cmd.PreviewDigest == "" ||
		cmd.InputDigest == "" || cmd.ApprovalID == "" {
		return "", specconst.New(specconst.Invalid)
	}
	if cmd.Expired || cmd.PlanChanged {
		return "", specconst.New(specconst.Conflict)
	}
	fingerprint := command.Fingerprint(cmd.PreviewDigest + cmd.InputDigest + cmd.ApprovalID)
	approvalID := "approval-" + cmd.Key.Key
	if receipt, _, ok := p.ledger.Lookup(cmd.Key); ok {
		if _, err := p.ledger.Submit(cmd.Key, fingerprint, approvalID); err != nil {
			return "", err
		}
		p.steps = append(p.steps, stepSubmit)
		return approvalPath + receipt.OperationID, nil
	}
	if _, err := p.ledger.Submit(cmd.Key, fingerprint, approvalID); err != nil {
		return "", err
	}
	p.sealedDrafts[cmd.Identity.BindingVersionID] = true
	p.steps = append(p.steps, stepSealDraft)
	return approvalPath + approvalID, nil
}

// StartResult 区分 202 受理与未决，Location 只指权威操作查询。
type StartResult struct {
	// 该项登记值，标识，取自可信上下文或原命令
	Location string
	// 阶段，登记项，按本域不变式维护
	Phase command.Phase
}

// StartOperation 先验权、查原操作，再登记 AUTHORIZING 并绑定批准。
// 批准消费未知返回 504001，不下发、不返回 202、不重复消费批准。
func (p *Publication) StartOperation(key command.Key, operationID string,
	authReadback, approvalValid, consumptionConfirmed, planCurrent bool,
	now time.Time) (StartResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !authReadback {
		return StartResult{}, specconst.New(specconst.PolicyDown)
	}
	if receipt, phase, ok := p.ledger.Lookup(key); ok {
		return StartResult{Location: operationsPath + receipt.OperationID,
			Phase: phase}, nil
	}
	if !approvalValid || !planCurrent {
		return StartResult{}, specconst.New(specconst.Conflict)
	}
	if _, err := p.ledger.Submit(key, command.Fingerprint(operationID), operationID); err != nil {
		return StartResult{}, err
	}
	generation, err := p.ledger.Claim(operationID, "publisher", time.Minute, now)
	if err != nil {
		return StartResult{}, err
	}
	if !consumptionConfirmed {
		return StartResult{Phase: command.PhaseAuthorizing}, specconst.New(specconst.UpstreamTimeout)
	}
	if err := p.ledger.Mark(operationID, generation, command.PhaseQueued); err != nil {
		return StartResult{}, err
	}
	p.steps = append(p.steps, stepStartOperation)
	return StartResult{Location: operationsPath + operationID, Phase: command.PhaseQueued}, nil
}

// StableTargetKey 由原操作、目标与动作确定，不随键名或重试变化。
func StableTargetKey(operationID, target, action string) string {
	return operationID + ":" + target + ":" + action
}

// RecoveryAction 表达恢复裁决，未排除的副作用保持对账或人工介入。
type RecoveryAction string

const (
	// 该项登记值，固定取值，口径以正式文档为准
	RecoveryResupply RecoveryAction = actionResupply
	// Recovery回执，固定取值，口径以正式文档为准
	RecoveryReceipt RecoveryAction = actionReceipt
	// Recovery对账，固定取值，口径以正式文档为准
	RecoveryReconcile RecoveryAction = actionReconcile
	// Recovery人工，固定取值，口径以正式文档为准
	RecoveryManual RecoveryAction = actionManual
)

// Recover 只在明确未应用且仍获准、目标具备去重或条件写能力时补发。
// 不具备能力时转人工对账，不自动补发、不改成成功、不新建操作。
func Recover(targetApplied, explicitlyNotApplied, stillApproved,
	dedupCapable, conditionalWrite bool) (RecoveryAction, error) {
	if targetApplied {
		return RecoveryReceipt, nil
	}
	if !explicitlyNotApplied || !stillApproved {
		return RecoveryReconcile, nil
	}
	if !dedupCapable && !conditionalWrite {
		return RecoveryManual, nil
	}
	return RecoveryResupply, nil
}

// TargetTrace 是目标侧调用轨迹，只读目标不得出现任何写入痕迹。
type TargetTrace struct {
	// 读Back，判定项，按当前权威事实取值
	ReadBack bool
	// 副本已创建，判定项，按当前权威事实取值
	CopyCreated bool
	// 配置已写入，判定项，按当前权威事实取值
	ConfigWritten bool
	// 写入回执，判定项，按当前权威事实取值
	WriteReceipt bool
}

// TargetReadback 分目标保存期望摘要、实际读回与目标侧轨迹。
type TargetReadback struct {
	// 目标，标识，取自可信上下文或原命令
	Target string
	// 期望，标识，取自可信上下文或原命令
	Expected string
	// 实际，标识，取自可信上下文或原命令
	Actual string
	// 类型，标识，取自可信上下文或原命令
	Kind string
	// 未知，判定项，按当前权威事实取值
	Unknown bool
	// 轨迹，登记项，按本域不变式维护
	Trace TargetTrace
}

// VerifyTargetReadback 只在实际读回与锁定引用一致时可推进。
// 只读目标零写入、缺读回不推进，不能以缺少写回执替代实际读回。
func VerifyTargetReadback(r TargetReadback) error {
	if r.Kind == TargetReadOnly &&
		(r.Trace.CopyCreated || r.Trace.ConfigWritten || r.Trace.WriteReceipt) {
		return specconst.New(specconst.Conflict)
	}
	if !r.Trace.ReadBack {
		return specconst.New(specconst.DependencyDown)
	}
	if r.Unknown {
		return specconst.New(specconst.UpstreamTimeout)
	}
	if r.Expected == "" || r.Expected != r.Actual {
		return specconst.New(specconst.Conflict)
	}
	return nil
}

// VerifyProbeLane 拒绝错泳道，不回退未批准的默认目标。
func VerifyProbeLane(expected, actual string) error {
	if expected == "" || expected != actual {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// DefaultTrafficBinding 保证候选写入后普通流量仍走仍获准的旧生效绑定。
func DefaultTrafficBinding(candidateWritten, oldBindingApproved, authorityUp bool,
	oldBinding string) (string, error) {
	if !authorityUp {
		return "", specconst.New(specconst.DependencyDown)
	}
	if !oldBindingApproved || oldBinding == "" {
		return "", specconst.New(specconst.Forbidden)
	}
	_ = candidateWritten
	return oldBinding, nil
}

// CommitPointer 一次条件提交生效指针，复核代次、阻断、探测回执与物理写权。
func (p *Publication) CommitPointer(lane string, expectedGeneration int64,
	blocked, probeReceiptVerified, writeAuthorityVerified bool, binding string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := VerifyProbeLane(probeLane, lane); err != nil {
		return err
	}
	if !probeReceiptVerified || !writeAuthorityVerified {
		return specconst.New(specconst.DependencyDown)
	}
	if blocked || p.blocked || expectedGeneration != p.generation {
		return specconst.New(specconst.Conflict)
	}
	p.pointer = binding
	p.steps = append(p.steps, stepPointerCommit)
	return nil
}

// Pointer 返回当前生效指针，迟到的回执不得改写它。
func (p *Publication) Pointer() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pointer
}

// EvidenceGroups 只返回三类证据分组，activation_evidence 仍属私有候选。
func EvidenceGroups() []string { return []string{EvidenceCandidate, EvidencePointer, EvidenceEntry} }

// ActivationEvidenceIsCandidateOnly 说明候选分组不新增公开状态枚举。
func ActivationEvidenceIsCandidateOnly() bool { return true }

// ActivationDecision 只在必需入口全覆盖且当前门禁仍一致时写 SUCCEEDED。
func ActivationDecision(required []string, confirmed map[string]bool,
	timedOut, pointerReceiptOnly, newBlock, generationStable bool) (command.Phase, error) {
	for _, entry := range required {
		if !confirmed[entry] {
			return command.PhaseReconciling, nil
		}
	}
	if timedOut || pointerReceiptOnly || newBlock || !generationStable {
		return command.PhaseReconciling, nil
	}
	return command.PhaseSucceeded, nil
}

// BudgetExhausted 在自动查证预算耗尽时告警转人工，不新建操作、不清除未决。
func BudgetExhausted(budget, attempts, operationsCreated int) (command.Phase, bool, error) {
	if attempts <= budget {
		return command.PhaseReconciling, false, nil
	}
	if operationsCreated != 0 {
		return command.PhaseReconciling, false, specconst.New(specconst.Conflict)
	}
	return command.PhaseReconciling, true, nil
}

// ScanPending 列出未决与超租约操作，供后台按原操作、原键与原目标键恢复。
func (p *Publication) ScanPending(now time.Time) []command.Work {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ledger.Scan(now)
}

// ClaimOperation 条件写租约并递增执行代次，旧执行者不得提交结果。
func (p *Publication) ClaimOperation(id, owner string, now time.Time) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ledger.Claim(id, owner, time.Minute, now)
}

// PersistTargetIntent 在外部调用前登记逐目标副作用意图与期望摘要。
func (p *Publication) PersistTargetIntent(id string, generation int64, target,
	digest string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ledger.PersistIntent(id, generation, StableTargetKey(id, target, "write"), digest)
}

// RecordTargetReadback 只在当前执行代次补记读回，迟到回执只留历史证据。
func (p *Publication) RecordTargetReadback(id string, generation int64, target,
	digest string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ledger.RecordReadback(id, generation, StableTargetKey(id, target, "write"), digest)
}

// MarkOperation 只允许当前执行代次推进阶段，未知后果保持 RECONCILING。
func (p *Publication) MarkOperation(id string, generation int64, phase command.Phase) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ledger.Mark(id, generation, phase)
}

// ManualAlert 登记告警转人工，不改写已提交的本域事实。
func (p *Publication) ManualAlert() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steps = append(p.steps, stepManualAlert)
}

// LaneOf 只按绑定坐标取泳道，不把默认泳道当候选写入的合法作用域。
func LaneOf(id BindingIdentity) string {
	if strings.TrimSpace(id.Lane) == "" {
		return defaultLane
	}
	return id.Lane
}
