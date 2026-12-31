package deliverypublication

// 本文件实现阻断登记、恢复门禁、回滚漂移与同页办理边界的机制层投影。
// 证据等级为「模拟」，不作真实组件集成、隔离端到端或正式验收结论；
// 真实串行裁决由 cp_delivery 的本域事务与最小权限角色承接。
// 停用独立持久登记阻断并原子推进发布代次与阻断修订，不排发布队列；
// 200 只证明权威已登记，实际所有适用入口已拒绝须逐入口确认。
// 阻断登记与激活／恢复在本库对同一绑定按同一门禁记录串行裁决：
// 激活先提交而后阻断时阻断立即否决该生效绑定的新准入，
// 阻断先提交而旧修订激活／恢复后到时旧修订提交被拒，
// 不改写原发布历史、不要求先终止原操作。
// 每项阻断独立记录，解除一项不覆盖其他拒绝；
// 企业封禁与员工撤权只能由原权威解除，发布域不得代办。
// 恢复先持久安装并确认所有相关普通入口的独立恢复门禁，
// 再由原权威解除本项阻断，之后复核整改证据、现行授权、
// 其他阻断、目标读回与获准受控探测。
// 门禁安装后某入口重启导致状态丢失、验证结果未知、期间新增
// 其他阻断或收到迟到回执时，普通流量继续拒绝，
// 不靠迟到回执放量，按原恢复记录对账。
// 回滚以历史健康版本生成新的精确计划和操作，
// 按当前权限、审批策略、依赖及适用评测重新核验；
// 回滚不顺带解封、不复活撤权、不复用失效批准。
// 退役先禁止新增引用，引用权威不可用或保留期未满时不清理，
// 首期不自动物理删除历史版本。
// 技术漂移确认不符时隔离受影响入口并告警，
// 不改治理摘要迎合现场，也不缩小覆盖范围或自动放量。
// 「封存未知不进入预览」的同页办理边界：
// 封存应答未知或资源域已封存但客户端未收妥时，
// 69／70／发布触发均为零；按原命令查证并确证同一版本已封存，
// 目标与证据齐备、当前有权后才可继续 69，69 成功也不自动送审。
// 设计侧用例只作状态／差异／责任域与证据等级登记，
// 静态核对不写成联签、真实联验或放行证据。
// 拒绝码仍由 internal/platform/specconst 单一设施提供，
// 本文件不拼装响应、不构造裸 error、不写敏感原文进日志或追踪属性。
// 台账状态由责任域签认方给出首份交付物，开发线不代签、不提级，
// 缺真实组件夹具与同条件复测按台账单列阻塞。

import (
	"strconv"
	"sync"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 阻断修订、步骤名与设计侧台账路径。
	blockRevisionPrefix = "block-rev-"
	// decimal基准，固定取值，口径以正式文档为准
	decimalBase = 10
	// 步骤阻断Register，固定取值，口径以正式文档为准
	stepBlockRegister = "registerBlock"
	// 步骤移除阻断，固定取值，口径以正式文档为准
	stepRemoveBlock = "removeBlock"
	// 步骤入口Reject，固定取值，口径以正式文档为准
	stepEntryReject = "entryReject"
	// 步骤Rollback，固定取值，口径以正式文档为准
	stepRollback = "newRollbackPlan"
	// 用例台账Document，固定取值，口径以正式文档为准
	caseLedgerDocument = "../../docs/fixture-blockers.md"
	// 用例门禁待签，固定取值，口径以正式文档为准
	caseGatePending = "GATE_PENDING"
	// 用例证据Grade，固定取值，口径以正式文档为准
	caseEvidenceGrade = "模拟"
	// 用例阻断First，固定取值，口径以正式文档为准
	caseBlockFirst = "解除最后一条阻断"
	// 用例OldCredential，固定取值，口径以正式文档为准
	caseOldCredential = "直连旧凭据"
	// 用例CanaryRollback，固定取值，口径以正式文档为准
	caseCanaryRollback = "灰度漂移回滚"
	// 用例Old代次，固定取值，口径以正式文档为准
	caseOldGeneration = "旧代次拒绝"
)

// BlockRecord 是一项独立登记的阻断事实，不由激活或恢复顺便改写。
type BlockRecord struct {
	// 阻断标识，标识，取自可信上下文或原命令
	BlockID string
	// 绑定标识，标识，取自可信上下文或原命令
	BindingID string
	// 权威，标识，取自可信上下文或原命令
	Authority string
	// 原因，标识，取自可信上下文或原命令
	Reason string
}

// BlockResult 只证明权威已登记，不写成所有入口已拒绝。
type BlockResult struct {
	// 已登记，判定项，按当前权威事实取值
	Registered bool
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 阻断修订，标识，取自可信上下文或原命令
	Revision string
	// 该项登记值，判定项，按当前权威事实取值
	EntriesRejected bool
}

// BlockLedger 串行裁决阻断登记、激活／恢复与逐入口实际拒绝回执。
type BlockLedger struct {
	// 互斥锁，登记项，按本域不变式维护
	mu sync.Mutex
	// 阻断台账，集合，按本域事务边界维护
	blocks map[string]BlockRecord
	// 入口入口拒绝回执，集合，按本域事务边界维护
	entryReceipts map[string]bool
	// 观测步骤，集合，按本域事务边界维护
	steps []string
	// 代次，数值，用于代次或计数判定
	generation int64
	// 阻断修订，标识，取自可信上下文或原命令
	revision string
}

// NewBlockLedger 建立空阻断台账，不加载 fixture 或历史解除结论。
func NewBlockLedger() *BlockLedger {
	return &BlockLedger{blocks: make(map[string]BlockRecord),
		entryReceipts: make(map[string]bool)}
}

// RegisterBlock 独立登记并原子推进发布代次与阻断修订，不排发布队列。
func (b *BlockLedger) RegisterBlock(rec BlockRecord) (BlockResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rec.BlockID == "" || rec.BindingID == "" || rec.Authority == "" || rec.Reason == "" {
		return BlockResult{}, specconst.New(specconst.Invalid)
	}
	if _, exists := b.blocks[rec.BlockID]; exists {
		return BlockResult{}, specconst.New(specconst.Conflict)
	}
	b.blocks[rec.BlockID] = rec
	b.generation++
	b.revision = blockRevisionPrefix + strconv.FormatInt(b.generation, decimalBase)
	b.steps = append(b.steps, stepBlockRegister)
	return BlockResult{Registered: true, Generation: b.generation,
		Revision: b.revision}, nil
}

// SerialRuling 要求激活／恢复携带当前代次与阻断修订，旧修订提交被拒。
func (b *BlockLedger) SerialRuling(expectedGeneration int64, expectedRevision string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if expectedGeneration != b.generation || expectedRevision != b.revision {
		return specconst.New(specconst.Conflict)
	}
	return nil
}

// ConfirmEntry 登记逐入口实际拒绝回执，不以 200 登记替代。
func (b *BlockLedger) ConfirmEntry(entry string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entryReceipts[entry] = true
	b.steps = append(b.steps, stepEntryReject)
}

// AllEntriesRejected 只在必需入口全部给出实际拒绝回执时成立。
func (b *BlockLedger) AllEntriesRejected(required []string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, entry := range required {
		if !b.entryReceipts[entry] {
			return false
		}
	}
	return true
}

// RemoveBlock 只允许原权威解除，封禁与员工撤权不由发布域代办。
func (b *BlockLedger) RemoveBlock(id, authority string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.blocks[id]
	if !ok {
		return specconst.New(specconst.NotFound)
	}
	if rec.Authority != authority {
		return specconst.New(specconst.Forbidden)
	}
	delete(b.blocks, id)
	b.steps = append(b.steps, stepRemoveBlock)
	return nil
}

// BlockCount 返回仍有效的独立阻断条数，解除一项不覆盖其他拒绝。
func (b *BlockLedger) BlockCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.blocks)
}

// Steps 返回机制层观测步骤副本，供表驱动用例核对串行裁决顺序。
func (b *BlockLedger) Steps() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.steps...)
}

// RecoveryGate 是恢复门禁的当前事实，任一异常都使普通流量继续拒绝。
type RecoveryGate struct {
	// 已安装，判定项，按当前权威事实取值
	Installed bool
	// 确认，判定项，按当前权威事实取值
	Confirmed bool
	// 该项登记值，判定项，按当前权威事实取值
	RestartLost bool
	// 该项登记值，判定项，按当前权威事实取值
	TimedOut bool
	// 新Ban，判定项，按当前权威事实取值
	NewBan bool
	// Late回执，判定项，按当前权威事实取值
	LateReceipt bool
	// Other阻断台账，数值，用于代次或计数判定
	OtherBlocks int
}

// VerifyRecoveryGate 先确认门禁安装再允许解除，异常时按原恢复记录对账。
func VerifyRecoveryGate(gate RecoveryGate) error {
	if !gate.Installed || !gate.Confirmed || gate.RestartLost || gate.TimedOut ||
		gate.NewBan || gate.LateReceipt || gate.OtherBlocks > 0 {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// RollbackOutcome 表达回滚用新计划新操作，不顺带解封或自动物理删除。
type RollbackOutcome struct {
	// 新计划必需，判定项，按当前权威事实取值
	NewPlanRequired bool
	// 新操作必需，判定项，按当前权威事实取值
	NewOperationRequired bool
	// 该项登记值，判定项，按当前权威事实取值
	UnblocksBounds bool
	// Reuses审批，判定项，按当前权威事实取值
	ReusesApproval bool
	// 该项登记值，判定项，按当前权威事实取值
	PhysicalDeletion bool
}

// RollbackDecision 拒绝复用失效批准，回滚不改治理摘要、不复活撤权。
func RollbackDecision(currentBlocked, approvalValid bool) (RollbackOutcome, error) {
	_ = currentBlocked
	if !approvalValid {
		return RollbackOutcome{}, specconst.New(specconst.Conflict)
	}
	return RollbackOutcome{NewPlanRequired: true, NewOperationRequired: true}, nil
}

// DriftOutcome 表示漂移隔离与告警，不改治理摘要、首期不自动物理删除。
type DriftOutcome struct {
	// 该项登记值，判定项，按当前权威事实取值
	IsolateAffectedEntries bool
	// 告警，判定项，按当前权威事实取值
	Alert bool
	// 治理摘要Changed，判定项，按当前权威事实取值
	GovernanceDigestChanged bool
	// 该项登记值，判定项，按当前权威事实取值
	PhysicalDeletion bool
}

// DriftDecision 只隔离受影响入口并告警，不缩小覆盖范围或自动放量。
func DriftDecision(bool) DriftOutcome {
	return DriftOutcome{IsolateAffectedEntries: true, Alert: true}
}

// SamePageState 是封存后同页办理前的查证事实，客户端自报不作确证。
type SamePageState struct {
	// 封存响应未知，判定项，按当前权威事实取值
	SealResponseUnknown bool
	// 调用方NotReceived，判定项，按当前权威事实取值
	ClientNotReceived bool
	// Original命令Found，判定项，按当前权威事实取值
	OriginalCommandFound bool
	// Same版本已封存，判定项，按当前权威事实取值
	SameVersionSealed bool
	// 目标齐备，判定项，按当前权威事实取值
	TargetReady bool
	// 证据齐备，判定项，按当前权威事实取值
	EvidenceReady bool
	// 授权，判定项，按当前权威事实取值
	Authorized bool
}

// SamePageOutcome 分别计数 69、70 与发布触发，未查证时恒为零。
type SamePageOutcome struct {
	// 预览调用次数，数值，用于代次或计数判定
	PreviewCalls int
	// Submit调用次数，数值，用于代次或计数判定
	SubmitCalls int
	// Publish调用次数，数值，用于代次或计数判定
	PublishCalls int
}

// ContinueSamePage 按原命令查证并按当前权限裁决，69 成功也不自动送审。
func ContinueSamePage(state SamePageState) (SamePageOutcome, error) {
	if state.SealResponseUnknown || state.ClientNotReceived {
		return SamePageOutcome{}, specconst.New(specconst.UpstreamTimeout)
	}
	if !state.OriginalCommandFound || !state.SameVersionSealed {
		return SamePageOutcome{}, specconst.New(specconst.DependencyDown)
	}
	if !state.TargetReady || !state.EvidenceReady || !state.Authorized {
		return SamePageOutcome{}, specconst.New(specconst.DependencyDown)
	}
	return SamePageOutcome{PreviewCalls: 1}, nil
}

// DesignCases 返回 §4.5 图与 §7 验收判据的四项设计侧用例名。
func DesignCases() []string {
	return []string{caseBlockFirst, caseOldCredential, caseCanaryRollback, caseOldGeneration}
}

// CaseLedgerContract 返回设计侧台账路径与必须保持的状态、证据等级。
func CaseLedgerContract() (string, string, string) {
	return caseLedgerDocument, caseGatePending, caseEvidenceGrade
}
