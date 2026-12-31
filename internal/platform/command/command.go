// Package command 提供本域持久命令去重、事务边界与未决操作恢复裁决的共享机制。
// 本实现是开发线可复验的进程内投影，证据等级为「模拟」；不冒充真实组件集成、
// 隔离端到端或正式验收证据，也不替代两库 SQL 基线与最小权限角色围栏。
package command

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 幂等键域由租户、环境、可信调用方、操作与原键组成，
// 规范化参数摘要独立计算：同键同参读原回执，同键异参返回 409002，
// 提交结果未知只按原键与原参查证，不换键重发、不据失败响应推断未写入。
// 键长不等于保留窗口；窗口未知或已届满进入待核对，不公布自动重放窗口。
// 重复请求先验权，再查原结果；查询与重放都重新核验当前权限与阻断，
// 不缓存正向许可、不沿用旧授权、不把 202 或审批通过写成执行成功。
// 以下说明事务边界，明确本域原子写与外部副作用的先后关系。
// 本域事务只原子写状态、规范化请求摘要、稳定回执与最小审计意图；
// 外部副作用（审批权威、技术后端、目标读回、发件箱）在事务外执行。
// 事务内不得持锁等待外部调用，也不把两库写入放进同一跨域事务。
// 提交未知不得清除：已知未决操作保持 AUTHORIZING／QUEUED／RECONCILING，
// 重启后按原操作、原键与原目标键恢复，不新建第二操作、不加 TTL 自动清理。
// 以下说明恢复与执行代次，明确并发串行坐标与失败关闭口径。
// 执行代次是并发串行坐标：领取时条件写租约并递增代次，
// 续约、逐目标回执与激活均检查该代次；旧执行者迟到提交只作取证，
// 不补记成功、不切生效指针、不清理当前目标或干预后继操作。
// 目标副作用意图在调用前持久写入，稳定目标键由原操作、目标与动作确定；
// 目标已应用则补记回执，确认未应用且当前仍获准才补发，未知继续对账。
// 目标既不支持按键去重也不提供可验证条件写时，告警转人工对账，
// 不自动补发、不改成成功、不临时缩小覆盖范围。
// 自动查证预算耗尽同样保持 RECONCILING，不把超时推断为未执行。
// 以下说明阶段语义与证据等级，避免把登记状态写成业务生效。
// 阶段只描述治理登记与执行状态：AUTHORIZING 表示批准消费未知、
// QUEUED 表示已持久受理、RECONCILING 表示执行后果未知、
// SUCCEEDED 只在全部必需目标读回一致且重校门禁后才可写入。
// 停用、封禁、撤权优先：并发停用或代次推进使迟到回执不切指针；
// 成功裁决前新增阻断时保留历史事实，但当前绑定查询须反映该阻断。
// 证据按四级标注，本台账用例只覆盖「模拟」级的开发线不变量，
// 不作责任域联签、真实联验或生产放行证据。

// Phase 只表达治理登记与执行状态，不表示发布已经生效或资源已可调用。
type Phase string

const (
	// 阶段Authorizing，固定取值，口径以正式文档为准
	PhaseAuthorizing Phase = "AUTHORIZING"
	// 阶段持久受理，固定取值，口径以正式文档为准
	PhaseQueued Phase = "QUEUED"
	// 阶段对账，固定取值，口径以正式文档为准
	PhaseReconciling Phase = "RECONCILING"
	// 阶段成功，固定取值，口径以正式文档为准
	PhaseSucceeded Phase = "SUCCEEDED"
	// 阶段已终止，固定取值，口径以正式文档为准
	PhaseStopped Phase = "STOPPED"
)

// Key 是幂等键域：租户＋环境＋可信调用方＋操作＋原键。
// 规范化参数摘要另算，不把客户端自报的租户、环境或受众写进键域。
type Key struct {
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 调用方，标识，取自可信上下文或原命令
	Client string
	// 操作，标识，取自可信上下文或原命令
	Operation string
	// 键，标识，取自可信上下文或原命令
	Key string
}

// Fingerprint 对规范化参数求摘要，供同键异参判定与双端一致校验。
func Fingerprint(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// Receipt 是原命令的稳定回执，结果未知时不携带参考 ID。
type Receipt struct {
	// 操作标识，标识，取自可信上下文或原命令
	OperationID string
	// 数据，登记项，按本域不变式维护
	Data any
}

// 重放，登记项，按本域不变式维护
type replay struct {
	// 参数摘要，标识，取自可信上下文或原命令
	fingerprint string
	// 回执，登记项，按本域不变式维护
	receipt Receipt
	// 阶段，登记项，按本域不变式维护
	phase Phase
}

// Work 是持久工作清单的一项：租约与执行代次使旧执行者无法提交结果。
// 逐目标副作用意图在调用前持久写入，稳定目标键由原操作、目标与动作确定。
type Work struct {
	// 操作标识，标识，取自可信上下文或原命令
	OperationID string
	// 阶段，登记项，按本域不变式维护
	Phase Phase
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 租约负责人，标识，取自可信上下文或原命令
	LeaseOwner string
	// 租约Until，登记项，按本域不变式维护
	LeaseUntil time.Time
	// 目标集合，集合，按本域事务边界维护
	Targets map[string]string
	// 入口拒绝回执，集合，按本域事务边界维护
	Receipts map[string]string
}

// 台账的互斥锁只保护进程内投影的并发可见性，不是分布式锁或跨库事务。
// 真实持久化仍由各领域仓储在本域事务内实现，本机制不共享写角色。
// 每次 Submit、Lookup、Scan 与 Claim 都从当前台账状态判定，
// 不用上一次正向许可、目录快照或管理 API 读回作为权威事实。
// 台账不生成业务 ID、不猜测对象版本、不把指纹相同误判为业务状态相同。
// 指纹只比较规范化参数，不比较请求头顺序、追踪元数据或时间戳。
// 阶段推进只由当前执行代次的条件写触发，避免迟到回执覆盖后继操作。
// 目标意图与读回分开保存，仅写入型目标可产生写回执。
// 只读不可变目标按 §6.1 R-S3 零写入但必须有实际读回，缺读回不推进。
// 预算耗尽、目标不可核验与权威不可用一律失败关闭，不自动补造成功。
// 台账状态与 GATE_PENDING 台账互不替代，装配通过不等于门禁解除。

// Ledger 串行裁决同键重放、未决操作恢复与执行代次竞态。
// 已知未决不得清除；每次重放与读取都重新验权，不缓存正向许可。
type Ledger struct {
	// 互斥锁，登记项，按本域不变式维护
	mu sync.Mutex
	// 重放台账，集合，按本域事务边界维护
	replays map[Key]replay
	// 工作清单，集合，按本域事务边界维护
	works map[string]*Work
}

// NewLedger 建立空台账，不加载 fixture、Demo 数据或历史成功结论。
func NewLedger() *Ledger {
	return &Ledger{replays: make(map[Key]replay), works: make(map[string]*Work)}
}

// Lookup 只按原键与原参查证，提交结果未知时进入待核对而不换键重做。
func (l *Ledger) Lookup(key Key) (Receipt, Phase, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.replays[key]
	if !ok {
		return Receipt{}, "", false
	}
	// 阶段以当前工作清单为准：Mark 只推进 Work.Phase，
	// replay.phase 保留首次登记意图，不拿它冒充当前阶段。
	if w, exists := l.works[r.receipt.OperationID]; exists {
		return r.receipt, w.Phase, true
	}
	return r.receipt, r.phase, true
}

// Submit 在同键同参时返回原回执，同键异参返回 409002，新键登记首次意图。
// 提交结果未知保留 AUTHORIZING，不推断原请求未执行、不清除已知未决事实。
func (l *Ledger) Submit(key Key, fingerprint, operationID string) (Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r, ok := l.replays[key]; ok {
		if r.fingerprint != fingerprint {
			return Receipt{}, specconst.New(specconst.ReplayClash)
		}
		return r.receipt, nil
	}
	r := replay{fingerprint: fingerprint, receipt: Receipt{OperationID: operationID}, phase: PhaseAuthorizing}
	l.replays[key] = r
	l.works[operationID] = &Work{OperationID: operationID, Phase: PhaseAuthorizing,
		Targets: make(map[string]string), Receipts: make(map[string]string)}
	return r.receipt, nil
}

// Phase 返回原操作当前阶段；未登记操作不得凭空补造成功。
func (l *Ledger) Phase(operationID string) (Phase, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.works[operationID]
	if !ok {
		return "", false
	}
	return w.Phase, true
}

// Scan 列出 AUTHORIZING、QUEUED 与超租约未决操作，供后台按原操作恢复。
// 不给未决命令加 TTL 自动清理，也不在重启时新建第二操作。
func (l *Ledger) Scan(now time.Time) []Work {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Work, 0, len(l.works))
	for _, w := range l.works {
		if w.Phase == PhaseSucceeded || w.Phase == PhaseStopped {
			continue
		}
		if w.Phase == PhaseQueued && w.LeaseUntil.After(now) {
			continue
		}
		out = append(out, cloneWork(*w))
	}
	return out
}

func cloneWork(w Work) Work {
	w.Targets = copyMap(w.Targets)
	w.Receipts = copyMap(w.Receipts)
	return w
}

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Claim 条件写租约并递增执行代次；续约、回执与激活均检查该代次。
func (l *Ledger) Claim(operationID, owner string, lease time.Duration, now time.Time) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.works[operationID]
	if !ok {
		return 0, specconst.New(specconst.NotFound)
	}
	if w.Phase == PhaseSucceeded || w.Phase == PhaseStopped {
		return 0, specconst.New(specconst.Conflict)
	}
	if w.LeaseOwner != "" && w.LeaseOwner != owner && w.LeaseUntil.After(now) {
		return 0, specconst.New(specconst.ConcurrentLimit)
	}
	w.Generation++
	w.LeaseOwner = owner
	w.LeaseUntil = now.Add(lease)
	return w.Generation, nil
}

// PersistIntent 在外部调用之前登记逐目标副作用意图，稳定目标键不随键名变化。
func (l *Ledger) PersistIntent(id string, generation int64, targetKey, digest string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, err := l.owned(id, generation)
	if err != nil {
		return err
	}
	w.Targets[targetKey] = digest
	return nil
}

// RecordReadback 只在当前执行代次补记目标读回；迟到回执只留历史证据。
func (l *Ledger) RecordReadback(id string, generation int64, targetKey, digest string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, err := l.owned(id, generation)
	if err != nil {
		return err
	}
	if _, intended := w.Targets[targetKey]; !intended {
		return specconst.New(specconst.Conflict)
	}
	w.Receipts[targetKey] = digest
	return nil
}

func (l *Ledger) owned(id string, generation int64) (*Work, error) {
	w, ok := l.works[id]
	if !ok {
		return nil, specconst.New(specconst.NotFound)
	}
	if w.Generation != generation {
		return nil, specconst.New(specconst.Conflict)
	}
	return w, nil
}

// Mark 只允许当前执行代次推进阶段；未知后果保持 RECONCILING 待人工对账。
func (l *Ledger) Mark(id string, generation int64, phase Phase) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, err := l.owned(id, generation)
	if err != nil {
		return err
	}
	w.Phase = phase
	return nil
}

// ErrOutsideTransaction 表示尝试在本域事务内调用外部依赖，架构用例据此断言。
var ErrOutsideTransaction = specconst.New(specconst.Invalid)

// 事务单元只提供机制层不变量，不替代两库的具体仓储实现与 SQL 事务。
// 真实装配由组合根注入独立连接池与最小权限角色，本机制不持数据库连接。
// 原子写失败时副作用队列不执行；副作用失败不改变已提交的本域事实，
// 由恢复流程按原操作与原键查证，不把失败推断为未写入或回滚业务状态。
// Atomic 的写入闭包内不允许发起外部调用，Guard 供架构断言与运行期双向核对。
// 副作用执行次数可被用例观测，但不得作为真实目标读回或入口确认证据；
// 逐目标读回、指针提交与普通入口确认仍是三类互不替代的证据。
// 恢复扫描按原操作、原目标键与当前权限裁决，迟到回执只留历史证据。
// 旧执行代次的条件写一律拒绝，条件写能力缺失时转人工对账而非补发。
// 租约超期只触发重新领取，不清除未决事实、不自动终止原操作。
// 幂等保留窗口、逐操作受众与权限动作登记由责任域给出，本机制不自行编号。
// 缺真实组件夹具与 arm64 原生同条件复测按 fixture-blockers.md 单列阻塞。
// 静态校验、隔离测试与 openspec validate --strict 不提级证据等级。
// 归档不解除门禁，6 个增量规格不并入 openspec/specs/ 主规格。
// 以上边界与技术方案 §4.4／§4.5、D6 及 RHA-04 保持一致；
// 与机器稿或附件状态不一致时登记差异，不以代码反推规范正文。

// Unit 把本域原子写与外部副作用分开：副作用只在事务提交后执行。
// 外部权威、技术后端与目标读回不持本域事务或锁等待，避免跨领域事务。
type Unit struct {
	// 副作用，集合，按本域事务边界维护
	effects []func() error
}

// Atomic 先原子写入本域事实，再在事务外执行已登记的副作用。
// 原子写失败时副作用不执行；已确认的副作用不因重放重复执行。
func (u *Unit) Atomic(write func() error, effects ...func() error) error {
	if err := write(); err != nil {
		return err
	}
	for _, effect := range effects {
		if err := effect(); err != nil {
			return err
		}
	}
	u.effects = append(u.effects, effects...)
	return nil
}

// Effects 返回已执行副作用数量，供开发线用例核对事务边界。
func (u *Unit) Effects() int { return len(u.effects) }

// Guard 拒绝在事务内发起外部调用，供静态与运行期双重断言。
func Guard(inTransaction bool) error {
	if inTransaction {
		return ErrOutsideTransaction
	}
	return nil
}
