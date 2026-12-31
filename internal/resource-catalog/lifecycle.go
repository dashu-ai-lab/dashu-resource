package resourcecatalog

// 本文件实现资源目录生命周期的机制层不变量，是开发线「模拟」级可复验投影。
// 真实持久化由 cp_catalog 的 4 张基线表与最小权限角色承接，
// 本进程内投影不冒充真实组件集成、隔离端到端或正式验收证据。
// 登记、封存、审批、受理与生效分别确认，不用草稿、过期授权、
// 审批通过或 HTTP 202 冒充生效；201 只表示资源登记到此结束。
// 资源版本标识内容、绑定版本标识目标配置修订、发布代次校验并发变化，
// 三类标识互不替换；陈旧修订、同键异参与未知结果都不推断原请求未执行。
// 目录快照与 ETag 不授予执行权限，实际调用按当前主体、对象、作用域、
// 绑定与阻断逐次判权；授权不可核验时失败关闭，不用旧许可或 Mock 兜底。
// 以下逐条给出 RCV-01 至 RCV-08 的实现边界，避免把机制层写成权威结论。
// RCV-01：登记在本域事务内原子创建资源、初稿与稳定回执，
// Location 只指资源详情，不预取版本、不创建第二份初稿、不建审批。
// 写入键域由可信身份上下文的租户、环境、调用方、操作与原键构成，
// 不接受请求头自报受众或租户；不同键撞同一业务标识须拒绝。
// RCV-02：续办只按确切版本直读，缺可信版本 ID 时按授权查列表并由用户选定，
// 不从列表顺序、唯一可见项、active_version_id 或最新版本推断初稿。
// 初稿直达响应头是未联签候选，未开放时不参与定位；
// 无头走 49→51、有头直读 51 是两套互不串用的常量与断言。
// RCV-03：封存携带确切版本的强 If-Match 与自身幂等键，
// 成功后内容不可覆盖，锁定摘要、依赖精确版本与摘要及适用审批引用。
// 陈旧修订按 412001 拒绝，已封存不重封；封存应答未知时保持待查证，
// 只按原命令与原键查证，确证同一版本已封存前不进入预览或送审。
// RCV-04：九类资源只登记核准技术端点、不可变包或提交或定义版本与摘要，
// 以及适用宿主范围；WORKER 不开放登记，可变标签与 latest 一律拒绝。
// 密钥只存引用，制品与定义不复制到目录库；提交新 Commit 只登记关系，
// 不重新发布 CODE、不改生效指针、不改源仓库或触发部署。
// RCV-05：单值 owner_ref 保留原契约、不改义不扩型，集合入口默认关闭。
// 集合视图使用自己的强 If-Match，治理修订与增删修订留痕；
// 常规操作不留空集合，异常缺位停止新审批，集合关系不授予权限。
// RCV-06：管理目录按当前授权、租户、环境与阻断过滤，读取不授予审批权限。
// 错租户、错环境或已撤权时不泄露对象、回执与 Location；
// transfers 转交与集合变更分别验权与留痕，互不代签且不改写治理修订。
// RCV-07：关系与封存依赖按确切版本读回，不读草稿、不拼接新旧投影。
// 版本或摘要不符返回可判定错误；跨读发现代次或门禁修订变化时重读，
// 无法取得同一权威视图则失败关闭，不静默切至新版本或别的泳道。
// RCV-08：以当前授权读取的确切草稿和绑定配置为基线分别判断变更，
// 两侧均未改不发编辑写请求，只改一侧只写该侧，只处理变更项。
// 基线缺失、过期或坐标变化时先核对，不把未知当未改；
// 版本相同不判定无需发布，改变环境或泳道才选择或创建独立绑定。
// 候选装配点只在台账登记：开关恒为关闭，注册尝试一律忽略，
// 不挂载路由、不投影公开目录、不生成生产客户端，台账不写成已联签。
// 与正式技术方案、API 主分册、三份附件和 02–07 规范的差异只登记不改写。
// 静态用例、隔离测试与 openspec validate --strict 不作联签、真实联验或放行证据。
// 归档不解除门禁，6 个增量规格不并入 openspec/specs/ 主规格。

import (
	"strings"
	"sync"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/command"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 候选装配点：未联签不注册、不投影公开、不生成生产客户端。
	candidateInitialVersionHeader = "X-Initial-Version-ID"
	// 候选负责人集合路径，固定取值，口径以正式文档为准
	candidateOwnersPath = "PATCH /internal/v1/resources/{resource_id}/owners"
	// 候选Submission路径，固定取值，口径以正式文档为准
	candidateSubmissionPath = "POST /internal/v1/resources/{resource_id}/submissions"
	// 候选Restorations路径，固定取值，口径以正式文档为准
	candidateRestorationsPath = "POST /internal/v1/delivery-bindings/{binding_id}" +
		// 该项，固定取值，口径以正式文档为准
		"/blocks/{block_id}/restorations"
	// 续办两种线规互不串用：无头走 49→51，有头直读 51。
	stepListVersions = 49
	// 步骤读版本，固定取值，口径以正式文档为准
	stepReadVersion = 51
	// 机制层可观测步骤名，用于断言登记到此结束与零编辑写请求。
	stepCreateResource = "createResource"
	// 步骤重放回执，固定取值，口径以正式文档为准
	stepReplayReceipt = "replayReceipt"
	// 步骤封存，固定取值，口径以正式文档为准
	stepSeal = "sealVersion"
	// 步骤预览，固定取值，口径以正式文档为准
	stepPreview = "previewPlan"
	// 步骤Submit，固定取值，口径以正式文档为准
	stepSubmit = "submitPlan"
	// 步骤Publish，固定取值，口径以正式文档为准
	stepPublish = "startPublication"
	// 步骤负责人Change，固定取值，口径以正式文档为准
	stepOwnerChange = "ownerChange"
	// 步骤转交，固定取值，口径以正式文档为准
	stepTransfer = "transfer"
	// 步骤记录关系，固定取值，口径以正式文档为准
	stepRecordRelation = "recordCodeRelation"
	// 状态、前缀与修订常量，避免业务语义字面量散落在代码中。
	draftStatus = "DRAFT"
	// 已封存状态，固定取值，口径以正式文档为准
	sealedStatus = "SEALED"
	// mutableTag可变最新标签，固定取值，口径以正式文档为准
	mutableTagLatest = "latest"
	// 执行者类型，固定取值，口径以正式文档为准
	workerKind = "WORKER"
	// 资源标识前缀，固定取值，口径以正式文档为准
	resourceIDPrefix = "res-"
	// 版本标识前缀，固定取值，口径以正式文档为准
	versionIDPrefix = "ver-"
	// 资源台账路径，固定取值，口径以正式文档为准
	resourcesPath = "/internal/v1/resources/"
	// 初稿ETag，固定取值，口径以正式文档为准
	draftETag = `"draft-1"`
	// 下一阻断修订，固定取值，口径以正式文档为准
	nextRevision = "rev-next"
	// business分隔符，固定取值，口径以正式文档为准
	businessSeparator = "|"
	// 码关系，固定取值，口径以正式文档为准
	codeRelation = "SERVICE-CODE"
	// 操作Create，固定取值，口径以正式文档为准
	operationCreate = "createResource"
	// 操作封存，固定取值，口径以正式文档为准
	operationSeal = "sealVersion"
)

// technicalKinds 是技术方案 §4.2 的九类资源；WORKER 不开放登记。
var technicalKinds = map[string]bool{
	"MCP": true, "SKILL": true, "PLUGIN": true, "MODEL": true, "AGENT": true,
	"WORKFLOW": true, "CODE": true, "SERVICE": true, "KNOWLEDGE_BASE": true,
}

// TechnicalReference 只保存稳定技术引用、不可变版本与摘要，不复制制品或密钥原文。
type TechnicalReference struct {
	// 类型，标识，取自可信上下文或原命令
	Kind string
	// 引用，标识，取自可信上下文或原命令
	Reference string
	// 版本，标识，取自可信上下文或原命令
	Version string
	// 摘要，标识，取自可信上下文或原命令
	Digest string
	// 宿主范围，标识，取自可信上下文或原命令
	HostScope string
	// 密钥引用，标识，取自可信上下文或原命令
	SecretRef string
	// 密钥Plaintext，标识，取自可信上下文或原命令
	SecretPlaintext string
	// 制品副本，标识，取自可信上下文或原命令
	ArtifactCopy string
}

// ExactVersion 拒绝 latest 与可变标签，只接受确切版本或提交标识。
func ExactVersion(version string) bool {
	if version == "" || version == mutableTagLatest {
		return false
	}
	return !strings.HasPrefix(version, "~") && !strings.HasPrefix(version, "^") &&
		!strings.ContainsAny(version, " \t")
}

// VerifyTechnicalReference 拒绝非确切版本、未开放类型与密钥或制品复制入库。
func VerifyTechnicalReference(ref TechnicalReference) error {
	if !technicalKinds[ref.Kind] || ref.Reference == "" || ref.HostScope == "" {
		return specconst.New(specconst.Invalid)
	}
	if !ExactVersion(ref.Version) || ref.Digest == "" {
		return specconst.New(specconst.Invalid)
	}
	if ref.SecretPlaintext != "" || ref.ArtifactCopy != "" {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// LockedDependency 只保存依赖的确切版本与摘要，不保存可变投影或草稿。
type LockedDependency struct {
	// 版本，标识，取自可信上下文或原命令
	Version string
	// 摘要，标识，取自可信上下文或原命令
	Digest string
}

// VerifyLockedDependency 拒绝 latest、可变标签或空摘要的依赖锁定。
func VerifyLockedDependency(dep LockedDependency) error {
	if !ExactVersion(dep.Version) || dep.Digest == "" {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// RegistrationCommand 是登记原命令，写入键来自可信调用方上下文。
type RegistrationCommand struct {
	// 键，标识，取自可信上下文或原命令
	Key string
	// 类型，标识，取自可信上下文或原命令
	Kind string
	// 名称，标识，取自可信上下文或原命令
	Name string
	// 负责人引用，标识，取自可信上下文或原命令
	OwnerRef string
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 调用方，标识，取自可信上下文或原命令
	Client string
	// 引用，登记项，按本域不变式维护
	Reference TechnicalReference
	// 参数摘要，标识，取自可信上下文或原命令
	Fingerprint string
}

// Draft 是登记时原子创建且不可覆盖的初稿投影。
type Draft struct {
	// 资源标识，标识，取自可信上下文或原命令
	ResourceID string
	// 版本标识，标识，取自可信上下文或原命令
	VersionID string
	// 该项登记值，标识，取自可信上下文或原命令
	ETag string
	// 状态，标识，取自可信上下文或原命令
	Status string
}

// registryEntry 一次登记原子写资源、初稿与回执，不预取版本或建审批。
type registryEntry struct {
	// 资源标识，标识，取自可信上下文或原命令
	ResourceID string
	// 初稿，登记项，按本域不变式维护
	Draft Draft
	// 参数摘要，标识，取自可信上下文或原命令
	Fingerprint string
	// 摘要，标识，取自可信上下文或原命令
	Digest string
	// 审批引用，标识，取自可信上下文或原命令
	ApprovalRef string
	// 依赖，集合，按本域事务边界维护
	Dependencies []LockedDependency
}

// Registry 是登记、封存与治理修订的串行坐标，锁只保护进程内投影。
type Registry struct {
	// 互斥锁，登记项，按本域不变式维护
	mu sync.Mutex
	// 资源台账，集合，按本域事务边界维护
	resources map[string]registryEntry
	// 版本状态，集合，按本域事务边界维护
	versions map[string]string
	// 该项登记值，集合，按本域事务边界维护
	businessKeys map[string]string
	// 关系台账，集合，按本域事务边界维护
	relations []string
	// 观测步骤，集合，按本域事务边界维护
	steps []string
	// 重放台账，集合，按本域事务边界维护
	replays *command.Ledger
	// 封存事实，集合，按本域事务边界维护
	seals map[string]bool
}

// NewRegistry 建立空登记台账，不加载 fixture 或历史成功结论。
func NewRegistry() *Registry {
	return &Registry{
		resources: make(map[string]registryEntry), versions: make(map[string]string),
		businessKeys: make(map[string]string), replays: command.NewLedger(),
		seals: make(map[string]bool),
	}
}

// Steps 返回机制层观测到的步骤副本，供表驱动用例核对写入次数。
func (r *Registry) Steps() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.steps...)
}

// Register 原子创建资源、初稿与回执；201 的 Location 只指资源详情。
// 同键同参返回原回执，不同键撞同一业务标识拒绝，不新建第二份初稿。
func (r *Registry) Register(cmd RegistrationCommand) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := VerifyTechnicalReference(cmd.Reference); err != nil {
		return "", err
	}
	key := command.Key{Tenant: cmd.Tenant, Environment: cmd.Environment,
		Client: cmd.Client, Operation: operationCreate, Key: cmd.Key}
	id := resourceIDPrefix + cmd.Key
	_, _, known := r.replays.Lookup(key)
	business := cmd.Kind + businessSeparator + cmd.Name
	if !known {
		if _, exists := r.businessKeys[business]; exists {
			return "", specconst.New(specconst.Conflict)
		}
	}
	receipt, err := r.replays.Submit(key, cmd.Fingerprint, id)
	if err != nil {
		return "", err
	}
	location := resourcesPath + receipt.OperationID
	if _, exists := r.resources[receipt.OperationID]; exists {
		r.steps = append(r.steps, stepReplayReceipt)
		return location, nil
	}
	r.businessKeys[business] = receipt.OperationID
	draft := Draft{ResourceID: id, VersionID: versionIDPrefix + cmd.Key,
		ETag: draftETag, Status: draftStatus}
	r.resources[id] = registryEntry{ResourceID: id, Fingerprint: cmd.Fingerprint, Draft: draft}
	r.versions[draft.VersionID] = draftStatus
	r.steps = append(r.steps, stepCreateResource)
	return location, nil
}

// LocateDraft 只按确切版本直读；缺可信版本 ID 时返回列表步骤由用户选定。
// 有头直读 51 与无头 49→51 不共用步骤集合，始终核对资源、版本与强 ETag。
func (r *Registry) LocateDraft(resourceID, versionID string, headerSigned bool) ([]int, Draft, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.resources[resourceID]
	if !ok {
		return nil, Draft{}, specconst.New(specconst.VersionAbsent)
	}
	if versionID == "" {
		// 缺可信版本 ID 时只按授权查询列表，由用户显式选定，不推断初稿。
		return []int{stepListVersions}, Draft{}, nil
	}
	if versionID != entry.Draft.VersionID || r.versions[versionID] != draftStatus {
		return nil, Draft{}, specconst.New(specconst.VersionAbsent)
	}
	if headerSigned {
		return []int{stepReadVersion}, entry.Draft, nil
	}
	return []int{stepListVersions, stepReadVersion}, entry.Draft, nil
}

// SelectDraft 只在用户显式选定确切版本后继办，不按列表顺序推断初稿。
func (r *Registry) SelectDraft(resourceID, chosen string) (int, Draft, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.resources[resourceID]
	if !ok || chosen == "" || chosen != entry.Draft.VersionID ||
		r.versions[chosen] != draftStatus {
		return 0, Draft{}, specconst.New(specconst.VersionAbsent)
	}
	return stepReadVersion, entry.Draft, nil
}

// Seal 用确切版本强 If-Match 封存，锁定内容摘要、依赖与适用审批引用。
// 版本内容不可覆盖，陈旧修订 412001，已封存不重封，审批待定不得继续。
func (r *Registry) Seal(key command.Key, resourceID, versionID, match, digest, approvalRef string,
	dependencies []LockedDependency) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.resources[resourceID]
	if !ok || versionID != entry.Draft.VersionID {
		return specconst.New(specconst.VersionAbsent)
	}
	if match != entry.Draft.ETag {
		return specconst.New(specconst.StaleETag)
	}
	if r.versions[versionID] == sealedStatus {
		return specconst.New(specconst.Conflict)
	}
	if digest == "" || approvalRef == "" {
		return specconst.New(specconst.Conflict)
	}
	for _, dep := range dependencies {
		if err := VerifyLockedDependency(dep); err != nil {
			return err
		}
	}
	if _, err := r.replays.Submit(key, digest, versionID); err != nil {
		return err
	}
	entry.Digest, entry.ApprovalRef, entry.Dependencies = digest, approvalRef, dependencies
	r.resources[resourceID] = entry
	r.versions[versionID] = sealedStatus
	r.seals[versionID] = true
	r.steps = append(r.steps, stepSeal)
	return nil
}

// Sealed 只报告已确证的封存事实，未知结果不补造成功。
func (r *Registry) Sealed(versionID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seals[versionID]
}

// QuerySeal 按原封存命令与原键查证，未确证时保持待查证，不换键重做。
func (r *Registry) QuerySeal(key command.Key, versionID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	receipt, _, ok := r.replays.Lookup(key)
	if !ok || receipt.OperationID != versionID {
		return false
	}
	return r.seals[versionID]
}

// CandidatePoints 登记候选隔离装配点，开关恒为关闭且不生成路由。
func CandidatePoints() map[string]bool {
	return map[string]bool{
		candidateInitialVersionHeader: false,
		candidateOwnersPath:           false,
		candidateSubmissionPath:       false,
		candidateRestorationsPath:     false,
	}
}

// TryRegisterCandidate 忽略候选注册尝试，不改变装配集合或台账状态。
func TryRegisterCandidate(string) bool { return false }

// CandidateLedgerSigned 表示台账未联签，静态断言不得写成已签认。
func CandidateLedgerSigned() bool { return false }

// CodeCommitOutcome 只表达关系登记结果，不包含任何发布或指针变更。
type CodeCommitOutcome struct {
	// 关系，标识，取自可信上下文或原命令
	Relation string
	// 该项登记值，判定项，按当前权威事实取值
	Republished bool
	// 生效指针Changed，判定项，按当前权威事实取值
	PointerChanged bool
	// 源仓库Changed，判定项，按当前权威事实取值
	RepositoryChanged bool
}

// RecordCodeCommit 只登记 CODE 关系与确切提交，不改版本、指针或源仓库。
func (r *Registry) RecordCodeCommit(resourceID, commit string) (CodeCommitOutcome, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.resources[resourceID]; !ok {
		return CodeCommitOutcome{}, specconst.New(specconst.NotFound)
	}
	if !ExactVersion(commit) {
		return CodeCommitOutcome{}, specconst.New(specconst.Invalid)
	}
	r.relations = append(r.relations, codeRelation+businessSeparator+commit)
	r.steps = append(r.steps, stepRecordRelation)
	return CodeCommitOutcome{Relation: codeRelation}, nil
}

// OwnerSet 是负责人集合视图的治理命令投影，使用集合自己的强 If-Match。
type OwnerSet struct {
	// 负责人集合，集合，按本域事务边界维护
	Owners []string
	// 负责人引用，标识，取自可信上下文或原命令
	OwnerRef string
	// 阻断修订，标识，取自可信上下文或原命令
	Revision string
}

// OwnerTrace 记录治理修订与增删修订留痕，不改写单值契约语义。
type OwnerTrace struct {
	// 命令标识，标识，取自可信上下文或原命令
	CommandID string
	// 阻断修订，标识，取自可信上下文或原命令
	Revision string
	// 新增，集合，按本域事务边界维护
	Added []string
	// 移除，集合，按本域事务边界维护
	Removed []string
}

// ApplyOwnerChange 原子维护集合、来源与单值投影；空集合或无效替代者拒绝。
func ApplyOwnerChange(current OwnerSet, match string, add, remove []string,
	replacement string) (OwnerSet, OwnerTrace, error) {
	if match != current.Revision {
		return current, OwnerTrace{}, specconst.New(specconst.StaleETag)
	}
	next := make(map[string]bool)
	for _, owner := range current.Owners {
		next[owner] = true
	}
	for _, owner := range add {
		next[owner] = true
	}
	for _, owner := range remove {
		delete(next, owner)
	}
	if len(next) == 0 {
		return current, OwnerTrace{}, specconst.New(specconst.Invalid)
	}
	ownerRef := current.OwnerRef
	if !next[ownerRef] {
		if replacement == "" || !next[replacement] {
			return current, OwnerTrace{}, specconst.New(specconst.Invalid)
		}
		ownerRef = replacement
	}
	owners := make([]string, 0, len(next))
	for owner := range next {
		owners = append(owners, owner)
	}
	trace := OwnerTrace{CommandID: stepOwnerChange, Revision: nextRevision,
		Added: add, Removed: remove}
	return OwnerSet{Owners: owners, OwnerRef: ownerRef, Revision: nextRevision}, trace, nil
}

// ApprovalAllowed 表示集合关系不授予使用、审批或发布权限，异常缺位停止新审批。
func ApprovalAllowed(set OwnerSet, approvalAuthorized, abnormalAbsence bool) bool {
	return approvalAuthorized && !abnormalAbsence && len(set.Owners) > 0 && set.OwnerRef != ""
}

// DirectoryEntry 是管理目录投影项，越权时对象、回执与 Location 均不外泄。
type DirectoryEntry struct {
	// 资源标识，标识，取自可信上下文或原命令
	ResourceID string
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 该项登记值，标识，取自可信上下文或原命令
	Location string
	// 回执，标识，取自可信上下文或原命令
	Receipt string
	// 阻断，判定项，按当前权威事实取值
	Blocked bool
}

// FilteredDirectory 按当前授权、租户、环境与阻断过滤，读取不授予审批权限。
func FilteredDirectory(entries []DirectoryEntry, trustedTenant, trustedEnv, tenant, env string,
	revoked, blocked bool) ([]DirectoryEntry, error) {
	if trustedTenant != tenant || trustedEnv != env || revoked || blocked {
		return nil, specconst.New(specconst.Forbidden)
	}
	out := make([]DirectoryEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.Tenant != trustedTenant || entry.Environment != trustedEnv || entry.Blocked {
			continue
		}
		out = append(out, entry)
	}
	return out, nil
}

// TransferTrace 分别记录转交与集合变更的验权留痕，互不代签。
type TransferTrace struct {
	// 转交Audit，标识，取自可信上下文或原命令
	TransferAudit string
	// 负责人Audit，标识，取自可信上下文或原命令
	OwnerAudit string
	// 治理阻断修订Changed，判定项，按当前权威事实取值
	GovernanceRevisionChanged bool
}

// TransferAndOwnerChange 分别验权与留痕，互不代签，且不因转交改写治理修订。
func TransferAndOwnerChange(transferAuthorized, ownerAuthorized bool) (TransferTrace, error) {
	if !transferAuthorized || !ownerAuthorized {
		return TransferTrace{}, specconst.New(specconst.Forbidden)
	}
	return TransferTrace{TransferAudit: stepTransfer, OwnerAudit: stepOwnerChange}, nil
}

// ReadRelations 只按确切封存版本读回关系，草稿与新旧拼接投影一律拒绝。
func ReadRelations(sealed bool) error {
	if !sealed {
		return specconst.New(specconst.DependencyDown)
	}
	return nil
}

// ReadExactDependency 只按确切封存版本读回依赖，不读草稿、不拼接新旧投影。
func ReadExactDependency(locked LockedDependency, sealed bool, gotVersion, gotDigest string,
	generationChanged, gateRevisionChanged bool) error {
	if !sealed || generationChanged || gateRevisionChanged {
		return specconst.New(specconst.DependencyDown)
	}
	if err := VerifyLockedDependency(locked); err != nil {
		return err
	}
	if gotVersion != locked.Version || gotDigest != locked.Digest {
		return specconst.New(specconst.Conflict)
	}
	return nil
}

// ChangeSide 标识同页办理时只处理变更项的两侧之一。
type ChangeSide string

const (
	// 侧资源，固定取值，口径以正式文档为准
	sideResource ChangeSide = "RESOURCE"
	// 侧目标，固定取值，口径以正式文档为准
	sideTarget ChangeSide = "TARGET"
)

// DecideChange 未改不写、只改一侧只写该侧；基线不明先查证，不把未知当未改。
func DecideChange(baselineKnown, resourceChanged, targetChanged bool) ([]ChangeSide, error) {
	if !baselineKnown {
		return nil, specconst.New(specconst.DependencyDown)
	}
	writes := make([]ChangeSide, 0, 2)
	if resourceChanged {
		writes = append(writes, sideResource)
	}
	if targetChanged {
		writes = append(writes, sideTarget)
	}
	return writes, nil
}

// PublicationNeeded 只由业务变更判定，版本相同不推出无需发布。
func PublicationNeeded(changed, versionSame bool) bool { return changed }

// PreviewAllowed 只在封存已确证、目标与证据齐备且当前有权时允许继续 69；
// 69 成功也不自动送审，封存未知不进入预览或发布触发。
func PreviewAllowed(sealed, targetReady, evidenceReady, authorized bool) bool {
	return sealed && targetReady && evidenceReady && authorized
}
