// Package contract 承载宿主路由目录与公共线规，是装配方与传输层的共享契约。
// 目录只登记状态，不代表路由已注册、契约已冻结或责任域已联签。
package contract

// Domain 是同宿主内按方法与路径分域的逻辑模块，不对应独立地址或进程。
type Domain string

const (
	// 域目录，固定取值，口径以正式文档为准
	DomainCatalog Domain = "resource-catalog"
	// 域发布域，固定取值，口径以正式文档为准
	DomainDelivery Domain = "delivery"
	// 域评测，固定取值，口径以正式文档为准
	DomainEval Domain = "evaluation"
	// 域Diagnostic，固定取值，口径以正式文档为准
	domainDiagnostic Domain = "diagnostic"
	// 状态Migrated，固定取值，口径以正式文档为准
	statusMigrated = "原评审迁移"
	// 状态候选，固定取值，口径以正式文档为准
	statusCandidate = "新私有候选"
	// 状态Handoff，固定取值，口径以正式文档为准
	statusHandoff = "交接增量候选"
	// 状态Diagnostic，固定取值，口径以正式文档为准
	statusDiagnostic = "通用诊断"
	// 候选计数，固定取值，口径以正式文档为准
	candidateCount = 11
	// 宿主操作计数，固定取值，口径以正式文档为准
	hostOperationCount = 40
	// 公开Mapping计数，固定取值，口径以正式文档为准
	publicMappingCount = 26
	// core操作计数，固定取值，口径以正式文档为准
	coreOperationCount = 29
	// 四级证据标注是公共线规的单一登记入口，各领域只引用不另造取值。
	EvidenceSimulation = "模拟"
	// 证据RealComponent，固定取值，口径以正式文档为准
	EvidenceRealComponent = "真实组件集成"
	// 证据隔离E2E，固定取值，口径以正式文档为准
	EvidenceIsolatedE2E = "隔离端到端"
	// 证据正式验收，固定取值，口径以正式文档为准
	EvidenceFormalAcceptance = "正式验收"
)

// 目录状态口径（下列说明只登记边界，不替责任域下结论）：
// 一、主分册 §2 的 40 项宿主操作中，29 项可在仓内 3 份评审稿机器稿核对，
// 另外 8 项 AI 评测与 3 项发布交接增量仍是候选，机器稿按 RM-G4 待补。
// 二、「原评审迁移」只表示有可核对的目标路径与 Schema，不等于逐接口线规已冻结；
// 索引占位表与标「待定」的字段／错误表不作开发冻结或验收基线。
// 三、「新私有候选」「交接增量候选」一律默认关闭：不挂载、不注册、
// 不生成生产客户端、不投影到公开控制面，也不生成候选 SDK 输入。
// 四、§6 三项增量提案（负责人集合、activation_evidence、restorations）与
// X-Initial-Version-ID 初稿直达响应头不计入 §2，只在台账登记、不进本目录。
// 五、控制面公开 /api/v2 V1.0.10 的 26 项映射只是正式公开基线的只读投影，
// 私有目标是否接线、受众与动作是否登记，须按 RS1／RM-G1 另行签认。
// 六、旧 /bindings 别名、旧 Governance 三项 Dify 专属操作与 /mcp、
// 模型推理、下载、知识访问代理均不迁入，也不从公开 operation_id 推导私有访问权。
// 以下为同宿主装配边界，说明分域与监听的唯一性。
// 装配边界：同宿主只有一个私有业务 HTTP 监听，三个逻辑模块按方法与路径分域，
// 组内经调用方定义的应用端口交互，不调用自身 HTTP、不配环回地址、
// 不注册独立 Nacos 服务、不访问对方仓储、不共享写角色或本地事务。
// GET /catalog 使用独立运行受众且不加 /internal/v1 前缀；
// GET /internal/v1/diagnostic-links?domain=... 是唯一诊断入口，
// 按逻辑模块精确验权，不聚合扫库，也不计入 40 项宿主操作。
// 以下为公共线规，说明报文、身份与原键的判定口径。
// 公共线规：成功与失败统一 code/message/data 三字段信封与真实 HTTP 状态，
// 同步错误满足 floor(code/1000)==HTTP；每入口新建 X-Request-ID，
// W3C traceparent 仅作诊断、不参与身份、幂等或授权判定；
// 401 带 WWW-Authenticate，405 无正文带 Allow，304 无正文，
// 失败响应 data:null，全部响应带 Cache-Control: no-store。
// 写命令 Idempotency-Key 送审值域 16–128 ASCII（评测附件 1–128 差异单列），
// 强 If-Match／If-Governance-Revision／If-None-Match 不互换；
// 键长不等于保留窗口，窗口未知或已届满只按原键只读查证，不换键重发。
// 租户、环境、主体取自可信身份上下文，不接受请求头自报；
// 宿主受众与领域动作同时核验，X-Governance-Delegation 只用于治理与发布域私有写，
// X-Task-Delegation 属运行／任务委托，工作流 PUBLISH 另需专用服务身份与 mTLS。
// 以下为失败语义，说明依赖不可用与状态不许冒充生效。
// 失败语义：授权权威、审批权威、技术后端与目标读回都是外部依赖；
// 权威不可核验时失败关闭并区分 503001–503004／504001 类别，
// 不返回假数据、空列表、缓存正向许可或沿用旧许可，不以 304 保留旧快照。
// 201/202 的 Location 只指持久创建的对象或已受理操作的权威查询入口，
// 202、审批通过、草稿、过期授权与目录快照都不冒充生效。
// 静态目录覆盖、openspec validate --strict 与隔离测试只证明材料自洽，
// 不作责任域联签、真实联验或生产放行证据；归档 ≠ 解除 ≠ 启用。

// Operation 是主分册 §2 的逐操作目录项：状态与候选开关决定能否注册。
// 审核状态以接口评审状态清单为唯一权威，目录不自行推定冻结值。
type Operation struct {
	// 方法，标识，取自可信上下文或原命令
	Method string
	// 路径，标识，取自可信上下文或原命令
	Path string
	// 操作标识，标识，取自可信上下文或原命令
	OperationID string
	// 域，登记项，按本域不变式维护
	Domain Domain
	// 状态，标识，取自可信上下文或原命令
	Status string
	// 候选，判定项，按当前权威事实取值
	Candidate bool
}

// 内部前缀，固定取值，口径以正式文档为准
const internalPrefix = "/internal/v1"

// operations 覆盖 40 项宿主操作：资源目录 14／发布 18／评测 8。
// 目录与发布各按主分册 §2 原顺序登记，评测与交接增量均为候选默认关闭。
// 同宿主只有一个私有业务监听，以下条目只是装配依据，不是独立网关或环回地址。
var operations = []Operation{
	// 资源目录 14 项：登记、治理读取、版本与运行目录。
	{"GET", internalPrefix + "/resources", "listResources", DomainCatalog, statusMigrated, false},
	{"POST", internalPrefix + "/resources", "createResource", DomainCatalog, statusMigrated, false},
	{"GET", internalPrefix + "/resources/{resource_id}", "getResource", DomainCatalog, statusMigrated, false},
	{"PATCH", internalPrefix + "/resources/{resource_id}", "editResource", DomainCatalog, statusMigrated, false},
	{"POST", internalPrefix + "/resources/{resource_id}/transfers", "requestResourceTransfer",
		DomainCatalog, statusMigrated, false},
	{"POST", internalPrefix + "/resources/{resource_id}/transfer-fulfillments", "fulfillResourceTransfer",
		DomainCatalog, statusMigrated, false},
	{"GET", internalPrefix + "/resources/{resource_id}/relations", "listRelations",
		DomainCatalog, statusMigrated, false},
	{"GET", internalPrefix + "/versions/{version_id}/dependencies", "resolveSealedDependencies",
		DomainCatalog, statusMigrated, false},
	// GET /catalog 使用独立运行受众，不加 /internal/v1 前缀，也不是管理员列表。
	{"GET", "/catalog", "getRuntimeCatalog", DomainCatalog, statusMigrated, false},
	{"GET", internalPrefix + "/resources/{resource_id}/versions", "listAuthorizedResourceVersions",
		DomainCatalog, statusMigrated, false},
	{"POST", internalPrefix + "/resources/{resource_id}/versions", "createAuthorizedResourceVersion",
		DomainCatalog, statusMigrated, false},
	{"GET", internalPrefix + "/resources/{resource_id}/versions/{version_id}", "getAuthorizedResourceVersion",
		DomainCatalog, statusMigrated, false},
	{"PATCH", internalPrefix + "/resources/{resource_id}/versions/{version_id}",
		"editAuthorizedResourceVersion", DomainCatalog, statusMigrated, false},
	{"POST", internalPrefix + "/resources/{resource_id}/versions/{version_id}/seal",
		"sealAuthorizedResourceVersion", DomainCatalog, statusMigrated, false},
	// 发布 18 项：绑定、版本、预览、提交、操作、对账、阻断与受理回执。
	{"GET", internalPrefix + "/delivery-bindings", "listBindings", DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings", "createBinding", DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/delivery-bindings/{binding_id}",
		"getBinding", DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/delivery-bindings/{binding_id}/versions", "listBindingVersions",
		DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings/{binding_id}/versions", "createBindingVersion",
		DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/delivery-bindings/{binding_id}/versions/{binding_version_id}",
		"getBindingVersion", DomainDelivery, statusMigrated, false},
	{"PATCH", internalPrefix + "/delivery-bindings/{binding_id}/versions/{binding_version_id}",
		"editBindingVersion", DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings/{binding_id}/plans/preview", "previewPlan",
		DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings/{binding_id}/submissions", "submitPlan",
		DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings/{binding_id}/operations", "startPublication",
		DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/operations", "listOperations", DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/operations/{operation_id}", "getOperation", DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/operations/{operation_id}/reconciliations", "reconcileOperation",
		DomainDelivery, statusMigrated, false},
	{"POST", internalPrefix + "/delivery-bindings/{binding_id}/blocks", "blockBinding",
		DomainDelivery, statusMigrated, false},
	{"GET", internalPrefix + "/delivery-bindings/{binding_id}/submissions/{approval_id}",
		"readDeliverySubmissionReceipt", DomainDelivery, statusMigrated, false},
	// AI 评测 8 项与发布交接 3 项：候选默认关闭，不注册、不生成生产客户端。
	{"POST", internalPrefix + "/evaluation-datasets", "—", DomainEval, statusCandidate, true},
	{"GET", internalPrefix + "/evaluation-datasets/{dataset_id}", "—", DomainEval, statusCandidate, true},
	{"POST", internalPrefix + "/evaluation-policies", "—", DomainEval, statusCandidate, true},
	{"GET", internalPrefix + "/evaluation-policies/{policy_id}", "—", DomainEval, statusCandidate, true},
	{"POST", internalPrefix + "/evaluation-runs", "—", DomainEval, statusCandidate, true},
	{"GET", internalPrefix + "/evaluation-runs/{run_id}", "—", DomainEval, statusCandidate, true},
	{"POST", internalPrefix + "/evaluation-runs/{run_id}/results", "—", DomainEval, statusCandidate, true},
	{"GET", internalPrefix + "/evaluation-evidence/{evidence_id}", "—", DomainEval, statusCandidate, true},
	{"GET", internalPrefix + "/active-bindings", "—", DomainDelivery, statusHandoff, true},
	{"POST", internalPrefix + "/workflow-publication-targets/resolve", "—", DomainDelivery, statusHandoff, true},
	{"POST", internalPrefix + "/workflow-publication-operations/lookup", "—", DomainDelivery, statusHandoff, true},
}

// diagnostic 是同一宿主的唯一诊断入口，按逻辑模块精确验权，不聚合扫库。
var diagnostic = Operation{
	Method: "GET", Path: internalPrefix + "/diagnostic-links",
	OperationID: "getDiagnosticLinks", Domain: domainDiagnostic, Status: statusDiagnostic,
}

// publicMappings 是主分册 §4 登记的 26 项公开投影，只作只读核验。
// 1 项封存映射：/api/v2/.../submissions → /internal/v1/.../seal，封存与发布是两件事。
// 11 项资源、11 项绑定、3 项操作按同方法同业务路径替换前缀，不新增公开路由。
var publicMappings = []Operation{
	{"GET", "/api/v2/resources", "listResources", DomainCatalog, statusMigrated, false},
	{"POST", "/api/v2/resources", "createResource", DomainCatalog, statusMigrated, false},
	{"GET", "/api/v2/resources/{resource_id}", "getResource", DomainCatalog, statusMigrated, false},
	{"PATCH", "/api/v2/resources/{resource_id}", "editResource", DomainCatalog, statusMigrated, false},
	{"POST", "/api/v2/resources/{resource_id}/transfers", "requestResourceTransfer",
		DomainCatalog, statusMigrated, false},
	{"POST", "/api/v2/resources/{resource_id}/transfer-fulfillments", "fulfillResourceTransfer",
		DomainCatalog, statusMigrated, false},
	{"GET", "/api/v2/resources/{resource_id}/relations", "listRelations", DomainCatalog, statusMigrated, false},
	{"GET", "/api/v2/resources/{resource_id}/versions", "listAuthorizedResourceVersions",
		DomainCatalog, statusMigrated, false},
	{"POST", "/api/v2/resources/{resource_id}/versions", "createAuthorizedResourceVersion",
		DomainCatalog, statusMigrated, false},
	{"GET", "/api/v2/resources/{resource_id}/versions/{version_id}", "getAuthorizedResourceVersion",
		DomainCatalog, statusMigrated, false},
	{"PATCH", "/api/v2/resources/{resource_id}/versions/{version_id}", "editAuthorizedResourceVersion",
		DomainCatalog, statusMigrated, false},
	// 公开提交只投影到封存，不投影为发布受理或生效。
	{"POST", "/api/v2/resources/{resource_id}/versions/{version_id}/submissions",
		"sealAuthorizedResourceVersion", DomainCatalog, statusMigrated, false},
	{"GET", "/api/v2/delivery-bindings", "listBindings", DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings", "createBinding", DomainDelivery, statusMigrated, false},
	{"GET", "/api/v2/delivery-bindings/{binding_id}", "getBinding", DomainDelivery, statusMigrated, false},
	{"GET", "/api/v2/delivery-bindings/{binding_id}/versions", "listBindingVersions",
		DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings/{binding_id}/versions", "createBindingVersion",
		DomainDelivery, statusMigrated, false},
	{"GET", "/api/v2/delivery-bindings/{binding_id}/versions/{binding_version_id}", "getBindingVersion",
		DomainDelivery, statusMigrated, false},
	{"PATCH", "/api/v2/delivery-bindings/{binding_id}/versions/{binding_version_id}", "editBindingVersion",
		DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings/{binding_id}/plans/preview", "previewPlan",
		DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings/{binding_id}/submissions", "submitPlan",
		DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings/{binding_id}/operations", "startPublication",
		DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/delivery-bindings/{binding_id}/blocks", "blockBinding",
		DomainDelivery, statusMigrated, false},
	{"GET", "/api/v2/operations", "listOperations", DomainDelivery, statusMigrated, false},
	{"GET", "/api/v2/operations/{operation_id}", "getOperation", DomainDelivery, statusMigrated, false},
	{"POST", "/api/v2/operations/{operation_id}/reconciliations", "reconcileOperation",
		DomainDelivery, statusMigrated, false},
}

// 以下查询函数只返回副本：目录本身是只读装配依据，调用方不得就地改写。
// 注册集合、候选集合与公开投影分别给出，避免「目录覆盖」被写成「路由已接线」。
// 计数常量同时用于静态断言，防止增删条目时静默偏离主分册 §2／§4。
// Operations 返回 40 项宿主目录的副本；调用方不得改写冻结的装配依据。
func Operations() []Operation { return append([]Operation(nil), operations...) }

// Diagnostic 返回唯一诊断入口，诊断不参与 40 项宿主操作计数。
func Diagnostic() Operation { return diagnostic }

// Registered 只返回非候选操作，供统一监听按方法与路径分域注册。
// 候选状态与启用状态分离：目录覆盖不等于路由已注册或契约已冻结。
func Registered() []Operation {
	out := make([]Operation, 0, len(operations))
	for _, op := range operations {
		if !op.Candidate {
			out = append(out, op)
		}
	}
	return out
}

// Candidates 返回 11 项候选，装配方只登记、不挂载、不注册。
func Candidates() []Operation {
	out := make([]Operation, 0, candidateCount)
	for _, op := range operations {
		if op.Candidate {
			out = append(out, op)
		}
	}
	return out
}

// PublicMappings 返回 26 项正式公开投影，仅作只读核验。
func PublicMappings() []Operation { return append([]Operation(nil), publicMappings...) }
