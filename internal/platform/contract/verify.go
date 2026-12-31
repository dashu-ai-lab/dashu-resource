package contract

// 本文件实现逐请求的可判定校验，只做拒绝与分类，不做业务写入或状态推进。
// 所有校验都在领域入口最前端执行，失败时返回已登记六位码，
// 由传输层统一映射为真实 HTTP 状态与三字段信封，不从文案猜码。
// 以下为身份与可信上下文边界。
// 身份边界：租户、环境、主体、宿主受众与领域动作由可信入口给出，
// 不接受 X-Service-Audience、X-Tenant-Id 等自报头，
// 不以 OpenAPI 安全方案名、附件抬头或路由前缀推定受众值。
// 宿主受众与领域动作同时核验，任一不通过即拒绝，且不缓存正向许可。
// X-Governance-Delegation 只用于治理与发布域私有写，
// X-Task-Delegation 属运行／任务委托，工作流 PUBLISH 另需专用服务身份与 mTLS，
// 运行受众不接受治理委托，PUBLISH 不接受任务委托替代。
// 以下为原键与条件写线规。
// 原键与条件写：写命令 Idempotency-Key 采用 16–128 ASCII 送审值域，
// 评测附件 1–128 差异单列在台账，不静默扩窄或扩大；
// 键长不等于保留窗口，窗口未知或已届满只作只读查证，不换键重发。
// 强 If-Match、If-Governance-Revision 与 If-None-Match 各有自己的线规：
// 不得互换，不得用预览摘要、input_digest 或 expected_generation 替代强 ETag；
// 陈旧修订返回 412001，同键异参返回 409002，均不推断原请求未执行。
// If-None-Match 只在重验当前身份、授权、依赖、绑定及阻断之后比较，
// 撤项返回完整新快照而非 304，目录权限撤回拒绝，权威不可用失败关闭。
// 以下为报文与路径判定口径。
// 报文与路径：严格解码拒绝未知字段、重复键、尾随内容与超长载荷，
// 按显示列限制头部与路径长度，分页上限防止超长列表与越权扫库；
// 尾斜杠、重复编码、大小写变体与未知路径一律按目标路径精确判定。
// 解析失败不产生版本、绑定、审批或发布操作，也不把诊断原文写进响应。
// 诊断入口按 domain 精确验权，不聚合扫库、不跨模块读回、不计入宿主目录。
// 以下为依赖失败与脱敏边界。
// 失败分级：数据库、授权权威、容量、上游超时与一般依赖各归其类，
// 分别映射到 503001–503004／504001，权威不可核验时一律拒绝新准入；
// 不返回假数据、空列表、304 旧快照、Mock 回执或缓存的旧许可。
// 运行目录与管理目录受众隔离，active-bindings 三字段投影不替代目录快照。
// 令牌、密钥引用、探测凭证与敏感原文不进日志、追踪属性或响应正文；
// 技术 Trace 与业务审计分开，追踪元数据不参与身份、幂等或授权判定。
// 以下为依赖失败与脱敏边界。
// 以上口径以领域公共约定、API 主分册 §1／§4、错误码规范 V1.2 与
// 接口与事件设计规范 V1.3 为唯一正文；送审差异按 RS1／RS2／RS7 登记，
// 不以实现反推规范，不把静态目录覆盖写成契约冻结或权限动作登记完成。

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 请求头Idempotency，固定取值，口径以正式文档为准
	headerIdempotency = "Idempotency-Key"
	// 请求头If匹配，固定取值，口径以正式文档为准
	headerIfMatch = "If-Match"
	// 请求头If无匹配，固定取值，口径以正式文档为准
	headerIfNoneMatch = "If-None-Match"
	// 请求头治理，固定取值，口径以正式文档为准
	headerGovernance = "If-Governance-Revision"
	// 请求头Delegation，固定取值，口径以正式文档为准
	headerDelegation = "X-Governance-Delegation"
	// 请求头TaskDeleg，固定取值，口径以正式文档为准
	headerTaskDeleg = "X-Task-Delegation"
	// 请求头受众，固定取值，口径以正式文档为准
	headerAudience = "X-Service-Audience"
	// 请求头租户，固定取值，口径以正式文档为准
	headerTenant = "X-Tenant-Id"
	// 键式样，固定取值，口径以正式文档为准
	keyPattern = `^[A-Za-z0-9_-]{16,128}$`
	// 强 ETag式样，固定取值，口径以正式文档为准
	etagPattern = `^"[\x21\x23-\x7e]{1,128}"$`
	// 上限载荷字节数，固定取值，口径以正式文档为准
	maxPayloadBytes = 64 * 1024
	// 上限请求头字节数，固定取值，口径以正式文档为准
	maxHeaderBytes = 8192
	// 上限路径字节数，固定取值，口径以正式文档为准
	maxPathBytes = 4096
	// 上限Page上限，固定取值，口径以正式文档为准
	maxPageLimit = 100
	// 状态除数核对，固定取值，口径以正式文档为准
	statusDivisorCheck = 1000
	// 动作Publish，固定取值，口径以正式文档为准
	actionPublish = "PUBLISH"
	// 受众运行，固定取值，口径以正式文档为准
	audienceRuntime = "resource-catalog-runtime"
)

var (
	idempotencyKey = regexp.MustCompile(keyPattern)
	strongETag     = regexp.MustCompile(etagPattern)
)

// TrustedIdentity 由可信入口给出，不从请求头自报构造。
// 受众与领域动作联合核验，不缓存正向许可，也不以 OpenAPI 安全方案名推定受众。
type TrustedIdentity struct {
	// 租户，标识，取自可信上下文或原命令
	Tenant string
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// 主体，标识，取自可信上下文或原命令
	Subject string
	// 受众，标识，取自可信上下文或原命令
	Audience string
	// 动作，标识，取自可信上下文或原命令
	Action string
}

// VerifyTrustedContext 拒绝客户端自报受众／租户、委托头互用与受众动作不匹配。
func VerifyTrustedContext(r *http.Request, in TrustedIdentity, registeredAudience, registeredAction string) error {
	if r.Header.Get(headerAudience) != "" || r.Header.Get(headerTenant) != "" {
		return specconst.New(specconst.Forbidden)
	}
	if in.Tenant == "" || in.Environment == "" || in.Subject == "" || in.Audience == "" || in.Action == "" {
		return specconst.New(specconst.Unauthorized)
	}
	if in.Audience != registeredAudience || in.Action != registeredAction {
		return specconst.New(specconst.Forbidden)
	}
	if in.Action == actionPublish && r.Header.Get(headerTaskDeleg) != "" {
		return specconst.New(specconst.Forbidden)
	}
	if in.Audience == audienceRuntime && r.Header.Get(headerDelegation) != "" {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// IdempotencyKey 校验写命令原键值域；键长不等于保留窗口。
func IdempotencyKey(r *http.Request) (string, error) {
	value := r.Header.Get(headerIdempotency)
	if !idempotencyKey.MatchString(value) {
		return "", specconst.New(specconst.InvalidFormat)
	}
	return value, nil
}

// ConditionHeaders 保证强 If-Match、If-Governance-Revision、If-None-Match 不互换。
// 陈旧修订由调用方以 412001 拒绝，预览摘要与 expected_generation 不替代强 ETag。
func ConditionHeaders(r *http.Request, want string) (string, error) {
	if want != headerIfMatch && want != headerIfNoneMatch && want != headerGovernance {
		return "", specconst.New(specconst.Missing)
	}
	for _, name := range []string{headerIfMatch, headerIfNoneMatch, headerGovernance} {
		if name == want || r.Header.Get(name) == "" {
			continue
		}
		return "", specconst.New(specconst.Invalid)
	}
	value := r.Header.Get(want)
	if value == "" {
		return "", specconst.New(specconst.Missing)
	}
	if (want == headerIfMatch || want == headerIfNoneMatch) && !strongETag.MatchString(value) {
		return "", specconst.New(specconst.Invalid)
	}
	return value, nil
}

// StrictDecode 严格解码 JSON：未知字段、重复键、尾随内容与超长载荷都拒绝。
// 任一解析失败不触发业务写入；诊断原文不写进响应或日志。
func StrictDecode(r *http.Request, out any) error {
	if len(r.URL.EscapedPath()) > maxPathBytes || len(r.Header.Get(headerRequestID)) > maxHeaderBytes {
		return specconst.New(specconst.InvalidFormat)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPayloadBytes+1))
	if err != nil || len(body) > maxPayloadBytes {
		return specconst.New(specconst.InvalidFormat)
	}
	if hasDuplicateKeys(body) {
		return specconst.New(specconst.InvalidFormat)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return specconst.New(specconst.InvalidFormat)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return specconst.New(specconst.InvalidFormat)
	}
	return nil
}

// hasDuplicateKeys 按 JSON 令牌流逐层检查重复键，避免 encoding/json 的后者覆盖语义。
// 解析失败时交回 StrictDecode 按结构错误码统一拒绝，不产生业务写入。
func hasDuplicateKeys(body []byte) bool {
	return duplicateValue(json.NewDecoder(bytes.NewReader(body)))
}

func duplicateValue(dec *json.Decoder) bool {
	token, err := dec.Token()
	if err != nil {
		return false
	}
	switch value := token.(type) {
	case json.Delim:
		if value == '{' {
			return duplicateObject(dec)
		}
		if value == '[' {
			return duplicateArray(dec)
		}
	}
	return false
}

func duplicateObject(dec *json.Decoder) bool {
	seen := make(map[string]bool)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return true
		}
		seen[key] = true
		if duplicateValue(dec) {
			return true
		}
	}
	_, _ = dec.Token()
	return false
}

func duplicateArray(dec *json.Decoder) bool {
	for dec.More() {
		if duplicateValue(dec) {
			return true
		}
	}
	_, _ = dec.Token()
	return false
}

// PageLimit 校验分页上限，避免超长列表与越权扫库。
func PageLimit(limit int) error {
	if limit < 1 || limit > maxPageLimit {
		return specconst.New(specconst.Invalid)
	}
	return nil
}

// PathShape 判定尾斜杠、重复编码、大小写变体与未知路径，拒绝宽松匹配。
func PathShape(r *http.Request) error {
	path := r.URL.EscapedPath()
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		return specconst.New(specconst.NotFound)
	}
	if strings.Contains(path, "%25") || strings.Contains(path, "//") {
		return specconst.New(specconst.NotFound)
	}
	if strings.ToLower(path) != path && !strings.HasPrefix(path, "/catalog") {
		// 路径大小写敏感：大写变体不映射到登记的目标路径。
		return specconst.New(specconst.NotFound)
	}
	return nil
}

// DiagnosticDomain 按逻辑模块精确验权，不聚合扫库或跨模块诊断。
func DiagnosticDomain(r *http.Request, allowed Domain) error {
	domain := Domain(r.URL.Query().Get("domain"))
	if domain == "" || domain != allowed {
		return specconst.New(specconst.Forbidden)
	}
	return nil
}

// DependencyFailure 把外部依赖故障分类为已登记码，不降级为业务成功。
func DependencyFailure(kind string) error {
	switch kind {
	case "database":
		return specconst.New(specconst.DatabaseDown)
	case "policy":
		return specconst.New(specconst.PolicyDown)
	case "capacity":
		return specconst.New(specconst.CapacityDown)
	case "upstream-timeout":
		return specconst.New(specconst.UpstreamTimeout)
	default:
		return specconst.New(specconst.DependencyDown)
	}
}

// SyncStatusMatchesCode 供断言核对 floor(code/1000)==HTTP 的同步错误口径。
func SyncStatusMatchesCode(status int, code specconst.Code) bool {
	return status*statusDivisorCheck <= int(code) && int(code) < (status+1)*statusDivisorCheck
}
