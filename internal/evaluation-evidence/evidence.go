// Package evaluationevidence 承载 AI 评测数据集、策略、运行与不可变证据的机制层投影。
// 本实现只覆盖开发线「模拟」级不变量，不冒充真实组件集成、
// 隔离端到端或正式验收；真实样本与 Job 身份由评测模块与隔离 Worker 承接。
// 评测域经调用方定义的应用端口与发布域交互，不访问对方仓储、
// 不共享数据库连接、写角色或本地事务，也不持本域事务等待外部调用。
// 数据集与策略以确切版本登记，201 的 Location 必含 version_id，
// 读回不指向 latest；阈值口径由服务端计算，字段正文以 AI 评测模块附件为准。
// 运行锁定候选、依赖、数据集及策略版本，隔离 Job／Worker 用独立身份
// 提交真实样本及回执，202 只表示 {operation_id,status} 受理。
// 运行材料与提交键不混入其他域的幂等命名空间，
// 样本回执缺独立 Job 身份、原 run／attempt 绑定或不可变样本引用不计入计算。
// 评测结果依据完整真实样本计算并保存与原运行对应的不可变证据，
// 重复同参报送返回原回执；样本不完整、错版本、过期或 UNKNOWN 不放行。
// 评测证据不保存第二份版本内容，不改写资源版本、绑定版本或生效指针，
// 也不因 PASS 自行批准申请或激活发布。
// 发布域经端口核对候选与依赖是否一致、证据是否仍有效及当前权限；
// 即使 PASS 仍须满足审批、下游读回和激活门禁，
// 候选、依赖、策略版本或当前权限变化时重新核对并阻止激活。
// 评测只在策略明确要求时参与；策略未要求评测的发布计划
// 不因评测候选入口全部关闭而被阻塞或等待。
// 8 项 AI 评测私有候选与 9 项待补机器稿登记为候选默认关闭或台账差异，
// 不挂载、不注册、不生成生产客户端；评测附件 1–128 的幂等键值域差异
// 与主分册 16–128 送审值域只登记、不静默扩窄或扩大。
// RM-G2／RM-G4 台账与接口评审状态清单是单一状态源，
// 开发线不自行编号、不推定冻结值、不把索引占位表当开发冻结基线。
// 证据按模拟、真实组件集成、隔离端到端与正式验收四级标注；
// 构造样本或本机夹具结果误标为更高等级时判定不符并要求更正。
// 静态用例、隔离测试与 openspec validate --strict 不作联签、
// 真实联验或生产放行证据，静态样本不冒充真实评测证据。
// 拒绝码仍由 internal/platform/specconst 单一设施提供，
// 本包不构造裸 error、不拼装响应、不生成第二套码表或自造六位编号。
// 规范化参数摘要与命令去重由 platform/command 承接，
// 同键同参读原回执、同键异参 409002、未知按原键只读查证。
// 与正式技术方案、API 主分册、AI 评测模块附件和 02–07 规范的
// 差异只登记不改写；缺真实组件夹具与同条件复测单列为阻塞。
// 台账保持 GATE_PENDING，归档不解除门禁，
// 6 个增量规格不并入 openspec/specs/ 主规格。

package evaluationevidence

import (
	"strings"
	"sync"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 值域、状态与路径常量；评测附件 1–128 与主分册 16–128 差异单列。
	versionIDParam = "version_id"
	// 可变最新标签版本，固定取值，口径以正式文档为准
	latestVersion = "latest"
	// 结果Pass，固定取值，口径以正式文档为准
	resultPass = "PASS"
	// 结果未知，固定取值，口径以正式文档为准
	resultUnknown = "UNKNOWN"
	// 评测Candidates，固定取值，口径以正式文档为准
	evaluationCandidates = 8
	// 待签Drafts，固定取值，口径以正式文档为准
	pendingDrafts = 9
	// 评测键下限，固定取值，口径以正式文档为准
	evalKeyMin = 1
	// 评测键上限，固定取值，口径以正式文档为准
	evalKeyMax = 128
	// sent键下限，固定取值，口径以正式文档为准
	sentKeyMin = 16
	// sent键上限，固定取值，口径以正式文档为准
	sentKeyMax = 128
	// 证据等级取公共线规单一登记值，评测域不另造取值或等级。
	EvidenceSimulation = contract.EvidenceSimulation
	// 证据RealComponent，固定取值，口径以正式文档为准
	EvidenceRealComponent = contract.EvidenceRealComponent
	// 证据隔离E2E，固定取值，口径以正式文档为准
	EvidenceIsolatedE2E = contract.EvidenceIsolatedE2E
	// 证据正式验收，固定取值，口径以正式文档为准
	EvidenceFormalAcceptance = contract.EvidenceFormalAcceptance
	// 误标依据用于拒绝构造样本冒充真实评测证据。
	basisConstructedSample = "constructed-sample"
	// basis本机Fixture，固定取值，口径以正式文档为准
	basisLocalFixture = "local-fixture"
	// 台账路径与登记关键字，只作只读核对。
	gatePendingDocument = "../../docs/gate-pending.md"
	// 台账Candidates，固定取值，口径以正式文档为准
	ledgerCandidates = "8 项 AI 评测私有候选机器稿"
	// 台账Domains，固定取值，口径以正式文档为准
	ledgerDomains = "幂等键长度、保留窗口与来源"
)

// evaluationCandidatePaths 登记 8 项评测私有候选，开关恒为关闭。
var evaluationCandidatePaths = []string{
	"/internal/v1/evaluation-datasets",
	"/internal/v1/evaluation-datasets/{dataset_id}",
	"/internal/v1/evaluation-policies",
	"/internal/v1/evaluation-policies/{policy_id}",
	"/internal/v1/evaluation-runs",
	"/internal/v1/evaluation-runs/{run_id}",
	"/internal/v1/evaluation-runs/{run_id}/results",
	"/internal/v1/evaluation-evidence/{evidence_id}",
}

// exactVersion 只接受非空、非 latest 且无空白的确切版本标识。
func exactVersion(version string) bool {
	return version != "" && version != latestVersion &&
		!strings.HasPrefix(version, "~") && !strings.ContainsAny(version, " \t")
}

// VersionedArtifact 是数据集或策略的确切版本登记材料。
type VersionedArtifact struct {
	// 类型，标识，取自可信上下文或原命令
	Kind string
	// 标识，标识，取自可信上下文或原命令
	ID string
	// 版本标识，标识，取自可信上下文或原命令
	VersionID string
}

// ArtifactLocation 要求 201 的 Location 必含确切 version_id，不返回可变快照。
func ArtifactLocation(a VersionedArtifact) (string, error) {
	if a.Kind == "" || a.ID == "" {
		return "", specconst.New(specconst.Missing)
	}
	if !exactVersion(a.VersionID) {
		return "", specconst.New(specconst.Invalid)
	}
	return "/internal/v1/" + a.Kind + "s/" + a.ID + "?" + versionIDParam + "=" + a.VersionID, nil
}

// RunLock 保存运行锁定的候选、依赖、数据集与策略确切版本。
type RunLock struct {
	// 候选，标识，取自可信上下文或原命令
	Candidate string
	// 依赖，标识，取自可信上下文或原命令
	Dependency string
	// 数据集，标识，取自可信上下文或原命令
	Dataset string
	// 策略，标识，取自可信上下文或原命令
	Policy string
}

// VerifyRunLock 要求提交锁定条件与运行锁定逐项一致，不复用其他运行结果。
func VerifyRunLock(locked, submitted RunLock) error {
	parts := []string{locked.Candidate, locked.Dependency, locked.Dataset, locked.Policy}
	for _, part := range parts {
		if !exactVersion(part) {
			return specconst.New(specconst.Invalid)
		}
	}
	if locked != submitted {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// SampleReceipt 是隔离 Job 的样本回执，必须绑定原 run 与 attempt。
type SampleReceipt struct {
	// 作业标识，标识，取自可信上下文或原命令
	JobID string
	// 运行标识，标识，取自可信上下文或原命令
	RunID string
	// 样本引用，标识，取自可信上下文或原命令
	SampleRef string
	// 尝试，数值，用于代次或计数判定
	Attempt int64
}

// VerifySampleReceipt 拒绝来源不明或缺绑定的回执，不计入结果计算。
func VerifySampleReceipt(receipt SampleReceipt, runID string) error {
	if receipt.JobID == "" || receipt.RunID == "" || receipt.RunID != runID ||
		receipt.Attempt <= 0 || !exactVersion(receipt.SampleRef) {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// Evidence 是一次评测运行的当前事实，不含构造样本或模拟回执。
type Evidence struct {
	// 运行标识，标识，取自可信上下文或原命令
	RunID string
	// 结果，标识，取自可信上下文或原命令
	Result string
	// 摘要，标识，取自可信上下文或原命令
	Digest string
	// 完整性，判定项，按当前权威事实取值
	Complete bool
	// 过期，判定项，按当前权威事实取值
	Expired bool
	// 锁定，登记项，按本域不变式维护
	Locked RunLock
	// 当前，登记项，按本域不变式维护
	Current RunLock
}

// EvidenceRecord 是与原运行对应的不可变证据，不保存第二份版本内容。
type EvidenceRecord struct {
	// 标识，标识，取自可信上下文或原命令
	ID string
	// 运行标识，标识，取自可信上下文或原命令
	RunID string
	// 结果，标识，取自可信上下文或原命令
	Result string
	// 不可变，判定项，按当前权威事实取值
	Immutable bool
}

// Evaluation 串行裁决证据登记，锁只保护进程内投影。
type Evaluation struct {
	// 互斥锁，登记项，按本域不变式维护
	mu sync.Mutex
	// 台账，集合，按本域事务边界维护
	ledger *command.Ledger
	// 证据，集合，按本域事务边界维护
	evidence map[string]EvidenceRecord
}

// NewEvaluation 建立空评测台账，不加载 fixture 或历史成功结论。
func NewEvaluation() *Evaluation {
	return &Evaluation{ledger: command.NewLedger(),
		evidence: make(map[string]EvidenceRecord)}
}

// SubmitEvidence 只在完整真实样本与锁定条件一致时形成不可变证据。
// 重复同参报送返回原回执，迟到报送只作取证，不新增第二份证据或版本。
func (e *Evaluation) SubmitEvidence(key command.Key, ev Evidence) (EvidenceRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !ev.Complete || ev.Expired || ev.Result == resultUnknown ||
		ev.Result == "" || ev.Digest == "" {
		return EvidenceRecord{}, specconst.New(specconst.Conflict)
	}
	if err := VerifyRunLock(ev.Locked, ev.Current); err != nil {
		return EvidenceRecord{}, err
	}
	fingerprint := command.Fingerprint(ev.RunID + ev.Digest + ev.Locked.Candidate +
		ev.Locked.Dependency + ev.Locked.Dataset + ev.Locked.Policy + ev.Result)
	receipt, err := e.ledger.Submit(key, fingerprint, "evidence-"+key.Key)
	if err != nil {
		return EvidenceRecord{}, err
	}
	if record, ok := e.evidence[receipt.OperationID]; ok {
		return record, nil
	}
	record := EvidenceRecord{ID: receipt.OperationID, RunID: ev.RunID,
		Result: ev.Result, Immutable: true}
	e.evidence[receipt.OperationID] = record
	return record, nil
}

// EvidenceCount 返回已登记证据份数，用于断言重复报送不新增第二份。
func (e *Evaluation) EvidenceCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.evidence)
}

// PublicationEvidencePort 核对证据有效与当前权限，PASS 不替代发布门禁。
func PublicationEvidencePort(record EvidenceRecord, candidateMatch, dependencyMatch,
	policyCurrent, approvalConsumed, readbackConsistent, entryConfirmed,
	authorized bool) (command.Phase, error) {
	if !record.Immutable || record.Result != resultPass || !candidateMatch ||
		!dependencyMatch || !policyCurrent || !authorized {
		return command.PhaseReconciling, nil
	}
	if !approvalConsumed || !readbackConsistent || !entryConfirmed {
		return command.PhaseReconciling, nil
	}
	return command.PhaseSucceeded, nil
}

// EvaluationCandidates 返回 8 项私有候选，开关恒为关闭。
func EvaluationCandidates() map[string]bool {
	out := make(map[string]bool, evaluationCandidates)
	for _, path := range evaluationCandidatePaths {
		out[path] = false
	}
	return out
}

// PendingMachineDrafts 登记 9 项待补机器稿，不生成生产客户端。
func PendingMachineDrafts() int { return pendingDrafts }

// IdempotencyDomains 登记评测附件与主分册送审值域差异，只作台账核对。
func IdempotencyDomains() (int, int, int, int) {
	return evalKeyMin, evalKeyMax, sentKeyMin, sentKeyMax
}

// CandidateRegistrationIgnored 忽略候选注册尝试，不挂载、不生成客户端。
func CandidateRegistrationIgnored(string) bool { return false }

// PlanBlockedByEvaluation 表示策略未要求的计划不因评测候选关闭而阻塞。
func PlanBlockedByEvaluation(policyRequiresEvaluation bool) bool {
	_ = policyRequiresEvaluation
	return false
}

// EvaluationWrites 表示评测只保存本域运行与证据事实，不改写跨域事实。
func EvaluationWrites() []string { return nil }

// EvidenceGradeConforms 拒绝把构造样本或本机夹具结果误标为更高等级。
func EvidenceGradeConforms(basis, claim string) error {
	if basis == basisConstructedSample || basis == basisLocalFixture {
		if claim != EvidenceSimulation {
			return specconst.New(specconst.Conflict)
		}
	}
	return nil
}

// LedgerKeywords 返回只读核对台账所需的关键字与路径，不改写台账正文。
func LedgerKeywords() (string, string, string) {
	return gatePendingDocument, ledgerCandidates, ledgerDomains
}
