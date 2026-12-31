package resourcecatalog

// 本文件实现运行目录快照与实际调用逐次验权的机制层不变量，证据等级为「模拟」。
// 真实入口证据由源系统、技术端点与权限权威的调用轨迹承接，
// 进程内投影不冒充真实组件集成、隔离端到端或正式验收。
// GET /catalog 使用独立运行受众，不加 /internal/v1 前缀，
// 不经公开控制面，也不与管理目录受众或执行许可互为别名。
// 目录快照与 ETag 只描述当前有权发现的有效资源，不授予执行权限；
// 实际调用按当前主体、对象、作用域、绑定与阻断逐次判权。
// 授权、当前阻断、绑定代次或源端事实不可核验时一律失败关闭，
// 不用 Mock、旧许可、缓存正向许可、目录快照或管理接口读回兜底。
// 以下给出 RRA-01 至 RRA-07 的实现边界，避免把静态判定写成入口实证。
// RRA-01：目标引擎为 HARNESS 与 WORKFLOW，DIFY 只保留旧兼容范围，
// 三者不互为别名、不共享 ETag、不跨引擎拼接绑定。
// 错泳道或绑定缺失时返回确定结果并拒绝新调用，不回退默认目标。
// RRA-02：条件读先重验身份、授权、依赖、发布绑定及阻断，
// 再比较同一范围的单个强 ETag；撤项返回 200 与完整新快照。
// 目录权限撤回时拒绝，权威不可用时返回已登记依赖错误，
// 均不用 304 保留仍含已撤项的旧列表，客户端必须替换旧快照。
// RRA-03：目录项只携带发布域的确切绑定引用与锁定消费依赖集合。
// 发布权威返回同一选路快照标识，代次或门禁修订变化时重新读取，
// 不能拼接新旧投影，无法取得一致视图则失败关闭。
// resource.reference 只是引用，不替代环境内当前消费资格。
// RRA-04：MCP tool_keys 只作锁定范围，不充当执行拦截。
// 每次调用按确切版本与原始工具名匹配、校验 Schema，
// 从已审查的参数映射唯一解析业务对象，再逐次判权。
// 工具未授权、对象越界、参数不唯一、目录过滤或共享 App Key
// 绕过都在业务处理前拒绝，且不缓存正向许可供后续复用。
// RRA-05：技术端点、制品字节、流程定义与源对象事实只读核对，
// 宿主不代理包字节、模型推理或知识访问，也不改写源系统。
// 源端能识别绑定、资源与主体并给出阻断证据时方可保留直连；
// 只认员工身份或不能强制时改受管入口，仍无法证明则不开放并登记阻塞。
// RRA-06：停用、封禁或撤权优先，拒绝下一次受影响调用，
// 含重试与恢复；不静默切至新版本或别的泳道。
// 旧锁定任务仅在旧版本仍获准、依赖可用且入口能解析该代次时继续，
// 没有兼容窗口也可明确拒绝，不从历史发布成功推导可放量。
// RRA-07：授权不可核验时失败关闭，技术 Trace 与业务审计分开，
// 认证凭据、密钥引用、探测凭证与敏感原文不进日志或追踪属性。
// 证据按模拟、真实组件集成、隔离端到端与正式验收四级标注；
// 管理接口读回、候选探测与模拟回执不冒充入口实证。
// 旧凭据直达的 §6 用例登记为验收线阻塞，状态保持 GATE_PENDING。
// 拒绝码仍由 internal/platform/specconst 单一设施提供，
// 本文件只判定业务条件，不拼装响应、不写日志、不生成第二套码表。
// 锁与事务边界沿用 command 包口径：外部依赖不持本域事务或锁等待，
// 目录读回与逐次验权都是外部权威判定，不把本地投影当权威事实。
// 与总体方案、资源技术方案、API 主分册、三份附件和 02–07 规范的差异
// 只登记不改写；静态用例与 openspec validate --strict 不提级证据。
// 缺真实组件夹具、arm64 原生同条件复测与责任域联签单列为阻塞，
// 归档不解除门禁，6 个增量规格不并入 openspec/specs/ 主规格。

import (
	"strings"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 运行受众与目标引擎：DIFY 只保留旧兼容范围，不与其他引擎共享 ETag。
	runtimeCatalogPath = "/catalog"
	// 运行受众，固定取值，口径以正式文档为准
	runtimeAudience = "runtime-catalog"
	// management受众，固定取值，口径以正式文档为准
	managementAudience = "management-catalog"
	// taskDelegation受众，固定取值，口径以正式文档为准
	taskDelegationAudience = "task-delegation"
	// 引擎Harness，固定取值，口径以正式文档为准
	engineHarness = "HARNESS"
	// 引擎工作流，固定取值，口径以正式文档为准
	engineWorkflow = "WORKFLOW"
	// 引擎Dify，固定取值，口径以正式文档为准
	engineDify = "DIFY"
	// default泳道，固定取值，口径以正式文档为准
	defaultLane = "default"
	// 源系统事实的处置模式与宿主禁止代理的动作。
	sourceDirect = "DIRECT"
	// 来源Managed，固定取值，口径以正式文档为准
	sourceManaged = "MANAGED"
	// 来源Closed，固定取值，口径以正式文档为准
	sourceClosed = "CLOSED"
	// 代理制品，固定取值，口径以正式文档为准
	proxyArtifact = "proxy-artifact"
	// 该项登记值，固定取值，口径以正式文档为准
	modelInfer = "model-inference"
	// knowledge读，固定取值，口径以正式文档为准
	knowledgeRead = "knowledge-access"
	// 证据等级取公共线规单一登记值，本域不另造取值或等级。
	EvidenceSimulation = contract.EvidenceSimulation
	// 证据RealComponent，固定取值，口径以正式文档为准
	EvidenceRealComponent = contract.EvidenceRealComponent
	// 证据隔离E2E，固定取值，口径以正式文档为准
	EvidenceIsolatedE2E = contract.EvidenceIsolatedE2E
	// 证据正式验收，固定取值，口径以正式文档为准
	EvidenceFormalAcceptance = contract.EvidenceFormalAcceptance
	// 非入口实证的依据，用于拒绝证据等级误标。
	basisManagementReadback = "management-readback"
	// basis候选探测，固定取值，口径以正式文档为准
	basisCandidateProbe = "candidate-probe"
	// basisSimulated回执，固定取值，口径以正式文档为准
	basisSimulatedReceipt = "simulated-receipt"
	// 验收阻塞项，固定取值，口径以正式文档为准
	acceptanceBlocker = "旧凭据直达的 §6 用例"
	// 阻塞项状态，固定取值，口径以正式文档为准
	blockerStatus = "GATE_PENDING"
	// 验收阻塞项Document，固定取值，口径以正式文档为准
	acceptanceBlockerDocument = "../../docs/fixture-blockers.md"
)

// sensitiveKeys 只用于脱敏，禁止把凭据或敏感原文写入日志与追踪属性。
var sensitiveKeys = map[string]bool{
	"authorization": true, "token": true, "secret_ref": true,
	"credential": true, "probe_credential": true, "plaintext": true, "api_key": true,
}

// knownEngine 只承认三类目标引擎，不把缺省泳道当作第四类引擎。
func knownEngine(engine string) bool {
	return engine == engineHarness || engine == engineWorkflow || engine == engineDify
}

// RuntimeAudience 只接受独立运行受众，管理受众与任务委托受众一律拒绝。
func RuntimeAudience(audience string) error {
	if audience != runtimeAudience {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// EngineBinding 按引擎与泳道精确取绑定，绑定缺失时拒绝而不回退默认目标。
func EngineBinding(engine, lane string, bindings map[string]string) (string, error) {
	if !knownEngine(engine) {
		return "", specconst.New(specconst.Invalid)
	}
	binding := bindings[engine+businessSeparator+lane]
	if binding == "" {
		return "", specconst.New(specconst.NotFound)
	}
	return binding, nil
}

// ScopedETag 把引擎、范围与当前修订纳入同一范围的强 ETag，不跨引擎复用。
func ScopedETag(engine, scope, revision string) string {
	return `"` + engine + ":" + scope + ":" + revision + `"`
}

// ConditionalRead 是一次运行目录条件读所需重验的当前权威事实。
type ConditionalRead struct {
	// 受众，标识，取自可信上下文或原命令
	Audience string
	// 引擎，标识，取自可信上下文或原命令
	Engine string
	// 范围，标识，取自可信上下文或原命令
	Scope string
	// 阻断修订，标识，取自可信上下文或原命令
	Revision string
	// If无匹配，标识，取自可信上下文或原命令
	IfNoneMatch string
	// 身份Valid，判定项，按当前权威事实取值
	IdentityValid bool
	// 授权，判定项，按当前权威事实取值
	Authorized bool
	// 权威可用，判定项，按当前权威事实取值
	AuthorityUp bool
	// 依赖可用，判定项，按当前权威事实取值
	DependenciesUp bool
	// Bindings可用，判定项，按当前权威事实取值
	BindingsUp bool
	// 阻断台账核对，判定项，按当前权威事实取值
	BlocksChecked bool
	// 项撤权，判定项，按当前权威事实取值
	ItemRevoked bool
	// 当前，集合，按本域事务边界维护
	Current []CatalogItem
}

// ConditionalOutcome 区分 304 无正文与 200 完整新快照，客户端必须替换旧快照。
type ConditionalOutcome struct {
	// 该项登记值，判定项，按当前权威事实取值
	NotModified bool
	// 快照，集合，按本域事务边界维护
	Snapshot []CatalogItem
	// Replace必需，判定项，按当前权威事实取值
	ReplaceRequired bool
	// 该项登记值，标识，取自可信上下文或原命令
	ETag string
}

// VerifyConditionalRead 先重验身份、授权、依赖、绑定及阻断，再比强 ETag。
// 撤项返回完整新快照；目录权限撤回或权威不可用均不用 304 兜底。
func VerifyConditionalRead(in ConditionalRead) (ConditionalOutcome, error) {
	if !in.AuthorityUp {
		return ConditionalOutcome{}, specconst.New(specconst.PolicyDown)
	}
	if err := RuntimeAudience(in.Audience); err != nil {
		return ConditionalOutcome{}, err
	}
	if !knownEngine(in.Engine) {
		return ConditionalOutcome{}, specconst.New(specconst.Invalid)
	}
	if !in.IdentityValid {
		return ConditionalOutcome{}, specconst.New(specconst.Unauthorized)
	}
	if !in.Authorized {
		return ConditionalOutcome{}, specconst.New(specconst.Forbidden)
	}
	if !in.DependenciesUp || !in.BindingsUp || !in.BlocksChecked {
		return ConditionalOutcome{}, specconst.New(specconst.DependencyDown)
	}
	etag := ScopedETag(in.Engine, in.Scope, in.Revision)
	if in.ItemRevoked {
		return ConditionalOutcome{NotModified: false, Snapshot: in.Current,
			ReplaceRequired: true, ETag: etag}, nil
	}
	if in.IfNoneMatch == etag {
		return ConditionalOutcome{NotModified: true, ETag: etag}, nil
	}
	return ConditionalOutcome{Snapshot: in.Current, ETag: etag}, nil
}

// BindingRef 是发布域的确切绑定引用，三类标识互不替换。
type BindingRef struct {
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 泳道，标识，取自可信上下文或原命令
	Lane string
	// 绑定标识，标识，取自可信上下文或原命令
	BindingID string
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 资源版本，标识，取自可信上下文或原命令
	ResourceVersion string
	// 摘要，标识，取自可信上下文或原命令
	Digest string
}

// CatalogItem 只携带确切绑定引用与锁定消费依赖集合，不授予执行权限。
type CatalogItem struct {
	// 资源标识，标识，取自可信上下文或原命令
	ResourceID string
	// 引用，标识，取自可信上下文或原命令
	Reference string
	// 绑定，登记项，按本域不变式维护
	Binding BindingRef
	// 依赖，集合，按本域事务边界维护
	Dependencies []LockedDependency
}

// RoutingSnapshot 是发布权威同一选路视图的标识与当前门禁修订。
type RoutingSnapshot struct {
	// 快照标识，标识，取自可信上下文或原命令
	SnapshotID string
	// 门禁阻断修订，标识，取自可信上下文或原命令
	GateRevision string
	// 代次，数值，用于代次或计数判定
	Generation int64
	// 该项登记值，集合，按本域事务边界维护
	Items []CatalogItem
}

// SameRoutingView 要求两次跨读取自同一权威视图，否则失败关闭并重读。
func SameRoutingView(first, second RoutingSnapshot) error {
	if first.SnapshotID != second.SnapshotID || first.Generation != second.Generation ||
		first.GateRevision != second.GateRevision {
		return specconst.New(specconst.DependencyDown)
	}
	return nil
}

// ConsumptionEligible 只按当前授权、租户、环境与确切绑定判定消费资格。
func ConsumptionEligible(item CatalogItem, tenant, env string, authorized, depsExact bool) bool {
	ref := item.Binding
	return authorized && depsExact && ref.Tenant == tenant && ref.Environment == env &&
		ref.BindingID != "" && ExactVersion(ref.ResourceVersion) && ref.Digest != ""
}

// ReferenceGrantsEligibility 明确 resource.reference 不替代当前消费资格。
func ReferenceGrantsEligibility() bool { return false }

// Invocation 是一次实际调用逐次验权所需的当前事实，不含缓存许可。
type Invocation struct {
	// 资源版本，标识，取自可信上下文或原命令
	ResourceVersion string
	// Tool名称，标识，取自可信上下文或原命令
	ToolName string
	// 该项登记值，集合，按本域事务边界维护
	ToolKeys []string
	// 该项登记值，集合，按本域事务边界维护
	ResolvedObjects []string
	// 主体，标识，取自可信上下文或原命令
	Subject string
	// 对象，标识，取自可信上下文或原命令
	Object string
	// 范围，标识，取自可信上下文或原命令
	Scope string
	// 绑定，登记项，按本域不变式维护
	Binding BindingRef
	// 该项登记值，判定项，按当前权威事实取值
	SchemaValid bool
	// 权威可用，判定项，按当前权威事实取值
	AuthorityUp bool
	// 阻断，判定项，按当前权威事实取值
	Blocked bool
	// SharedApp键，判定项，按当前权威事实取值
	SharedAppKey bool
	// 管理目录FilteredOnly，判定项，按当前权威事实取值
	DirectoryFilteredOnly bool
}

// VerifyInvocation 在业务处理前拒绝未授权工具、越界对象与非唯一参数解析。
// 每次都按当前事实判定，不缓存正向许可、不把目录过滤当作门禁证据。
func VerifyInvocation(inv Invocation) error {
	if !inv.AuthorityUp {
		return specconst.New(specconst.PolicyDown)
	}
	if !ExactVersion(inv.ResourceVersion) || !inv.SchemaValid {
		return specconst.New(specconst.InvalidFormat)
	}
	if inv.SharedAppKey || inv.DirectoryFilteredOnly || inv.Subject == "" {
		return specconst.New(specconst.Forbidden)
	}
	allowed := false
	for _, key := range inv.ToolKeys {
		if key == inv.ToolName {
			allowed = true
		}
	}
	if !allowed {
		return specconst.New(specconst.Forbidden)
	}
	if len(inv.ResolvedObjects) != 1 || inv.ResolvedObjects[0] != inv.Object {
		return specconst.New(specconst.Invalid)
	}
	if inv.Blocked || inv.Scope == "" || inv.Binding.BindingID == "" {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// SourceFact 是源端只读核对的事实与能否强制阻断的能力，不改源系统。
type SourceFact struct {
	// 类型，标识，取自可信上下文或原命令
	Kind string
	// 该项登记值，判定项，按当前权威事实取值
	EndpointTrusted bool
	// 制品摘要匹配，判定项，按当前权威事实取值
	ArtifactDigestMatch bool
	// 定义匹配，判定项，按当前权威事实取值
	DefinitionMatch bool
	// 来源对象匹配，判定项，按当前权威事实取值
	SourceObjectMatch bool
	// Recognizes绑定，判定项，按当前权威事实取值
	RecognizesBinding bool
	// Recognizes资源，判定项，按当前权威事实取值
	RecognizesResource bool
	// Recognizes主体，判定项，按当前权威事实取值
	RecognizesSubject bool
	// 员工身份Only，判定项，按当前权威事实取值
	EmployeeIdentityOnly bool
	// 该项登记值，判定项，按当前权威事实取值
	CanProve bool
}

// SourceDecision 给出直连、受管入口或不开放的裁决，并登记验收线阻塞。
type SourceDecision struct {
	// 模式，标识，取自可信上下文或原命令
	Mode string
	// 阻塞项，标识，取自可信上下文或原命令
	Blocker string
}

// VerifySourceFact 只读核对事实；源端不能强制时改受管入口，仍无法证明则不开放。
func VerifySourceFact(fact SourceFact) (SourceDecision, error) {
	if !fact.EndpointTrusted || !fact.ArtifactDigestMatch || !fact.DefinitionMatch ||
		!fact.SourceObjectMatch {
		return SourceDecision{Mode: sourceClosed, Blocker: acceptanceBlocker},
			specconst.New(specconst.DependencyDown)
	}
	if fact.EmployeeIdentityOnly || !fact.RecognizesBinding || !fact.RecognizesResource ||
		!fact.RecognizesSubject {
		return SourceDecision{Mode: sourceManaged}, nil
	}
	if !fact.CanProve {
		return SourceDecision{Mode: sourceClosed, Blocker: acceptanceBlocker},
			specconst.New(specconst.DependencyDown)
	}
	return SourceDecision{Mode: sourceDirect}, nil
}

// VerifyNoProxy 拒绝经宿主代理包字节、模型推理或知识访问，只读核对摘要。
func VerifyNoProxy(action string) error {
	if action == proxyArtifact || action == modelInfer || action == knowledgeRead {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// AdmissionState 汇总停用、封禁、撤权与阻断后使用旧事实的调用形态。
type AdmissionState struct {
	// 阻断，判定项，按当前权威事实取值
	Blocked bool
	// 封禁，判定项，按当前权威事实取值
	Banned bool
	// 撤权，判定项，按当前权威事实取值
	Revoked bool
	// Old目录，判定项，按当前权威事实取值
	OldCatalog bool
	// 该项登记值，判定项，按当前权威事实取值
	OldResolution bool
	// 该项登记值，判定项，按当前权威事实取值
	OldCredential bool
	// 重试，判定项，按当前权威事实取值
	Retry bool
	// 该项登记值，判定项，按当前权威事实取值
	Recovery bool
	// 权威可用，判定项，按当前权威事实取值
	AuthorityUp bool
}

// AdmissionPriority 让阻断优先，旧目录、旧解析、旧凭据与重试／恢复一并拒绝。
func AdmissionPriority(state AdmissionState) error {
	if !state.AuthorityUp {
		return specconst.New(specconst.PolicyDown)
	}
	// 停用、封禁或撤权优先；旧目录、旧解析结果、旧凭据与重试／恢复
	// 是阻断生效后的拒绝形态，不作为无阻断时的独立拒绝条件。
	if state.Blocked || state.Banned || state.Revoked {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// OldLockedTaskAllowed 只在旧版本仍获准、依赖可用且入口能解析该代次时继续。
func OldLockedTaskAllowed(oldVersionApproved, depsAvailable, entryResolvesGeneration bool) bool {
	return oldVersionApproved && depsAvailable && entryResolvesGeneration
}

// EvidenceGrade 拒绝把管理读回、候选探测或模拟回执误标为更高等级证据。
func EvidenceGrade(basis, claim string) error {
	if basis == basisManagementReadback || basis == basisCandidateProbe ||
		basis == basisSimulatedReceipt {
		if claim != EvidenceSimulation {
			return specconst.New(specconst.Conflict)
		}
	}
	return nil
}

// AcceptanceBlocker 返回旧凭据直达用例的登记项与未解除的门禁状态。
func AcceptanceBlocker() (string, string) { return acceptanceBlocker, blockerStatus }

// PartitionLog 把技术 Trace 与业务审计分开，并过滤凭据与敏感原文。
func PartitionLog(extra map[string]string) (map[string]string, map[string]string) {
	trace := map[string]string{"traceparent": "diagnostic-only"}
	audit := map[string]string{"operation": "admission"}
	for key, value := range extra {
		if sensitiveKeys[strings.ToLower(key)] {
			continue
		}
		if strings.HasPrefix(strings.ToLower(key), "audit.") {
			audit[key] = value
		} else {
			trace[key] = value
		}
	}
	return trace, audit
}
