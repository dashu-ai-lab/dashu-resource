// Package specconst 提供本仓唯一的带码错误设施，供宿主、领域与适配层共用。
// 约定：各层只返回已登记六位码的 Fault，传输层取码与可安全展示描述，
// 不把原因链原文、令牌或密钥引用写进响应正文与日志。
package specconst

import (
	"errors"
	"fmt"
)

// Code 是平台统一错误码规范 V1.2 已登记的六位码，前三位等于 HTTP 状态。
type Code int

const (
	// 不合法Format，固定取值，口径以正式文档为准
	InvalidFormat Code = 400001
	// 缺失，固定取值，口径以正式文档为准
	Missing Code = 400002
	// 不合法，固定取值，口径以正式文档为准
	Invalid Code = 400003
	// 该项登记值，固定取值，口径以正式文档为准
	Unauthorized Code = 401001
	// 过期，固定取值，口径以正式文档为准
	Expired Code = 401002
	// 拒绝，固定取值，口径以正式文档为准
	Forbidden Code = 403001
	// 该项登记值，固定取值，口径以正式文档为准
	NotFound Code = 404001
	// 版本Absent，固定取值，口径以正式文档为准
	VersionAbsent Code = 404002
	// 该项登记值，固定取值，口径以正式文档为准
	Conflict Code = 409001
	// 重放Clash，固定取值，口径以正式文档为准
	ReplayClash Code = 409002
	// 该项登记值，固定取值，口径以正式文档为准
	StaleETag Code = 412001
	// 该项登记值，固定取值，口径以正式文档为准
	TooManyRequests Code = 429001
	// Concurrent上限，固定取值，口径以正式文档为准
	ConcurrentLimit Code = 429002
	// 内部，固定取值，口径以正式文档为准
	Internal Code = 500001
	// 数据库不可用，固定取值，口径以正式文档为准
	DatabaseDown Code = 503001
	// 策略不可用，固定取值，口径以正式文档为准
	PolicyDown Code = 503002
	// 依赖不可用，固定取值，口径以正式文档为准
	DependencyDown Code = 503003
	// 容量不可用，固定取值，口径以正式文档为准
	CapacityDown Code = 503004
	// 上游超时，固定取值，口径以正式文档为准
	UpstreamTimeout Code = 504001
	// 下限码，固定取值，口径以正式文档为准
	minimumCode Code = 400001
	// 上限码，固定取值，口径以正式文档为准
	maximumCode Code = 504001
	// 状态除数，固定取值，口径以正式文档为准
	statusDivisor = 1000
)

// 码表是唯一登记入口：同步错误的前三位必须与真实 HTTP 状态一致。
// 结构与业务输入、身份、撤权、不可见、状态／原键冲突、条件写、限流并发、
// 依赖与容量、上游超时各归其类，传输层不再从文案猜测编号。
// 领域层不得持有 HTTP 响应写入器；错误在本域事务边界内产生，
// 外部依赖故障统一上抛依赖类码并由宿主失败关闭，不缓存正向许可。
// 原因链只保留在进程内，用于重启查证与本地诊断；重放与恢复时先重新验权，
// 已知未决不得因为错误被包装成 Internal 而清除。
// 未登记编号、裸 error 与 nil 错误都收敛到 Internal，不生成第二套错误框架。
var texts = map[Code]string{
	InvalidFormat: "请求格式不合法", Missing: "缺少必填参数", Invalid: "请求参数不合法",
	Unauthorized: "未提供有效凭据", Expired: "凭据已过期", Forbidden: "当前主体无操作权限",
	NotFound: "对象不存在或不可见", VersionAbsent: "资源版本不存在", Conflict: "当前业务状态不允许该操作",
	ReplayClash: "同一幂等键对应不同请求内容", StaleETag: "If-Match 不满足当前强 ETag",
	TooManyRequests: "请求频率超限", ConcurrentLimit: "并发超出上限", Internal: "服务内部错误",
	DatabaseDown: "数据库不可用", PolicyDown: "授权服务不可用", DependencyDown: "必需依赖不可用",
	CapacityDown: "容量不可用", UpstreamTimeout: "上游超时",
}

// Fault 同时携带已登记码、可安全展示描述与仅供内部诊断的原因链。
// 原因链通过 Unwrap 供本地排障，Error() 只返回可安全展示描述。
type Fault struct {
	// 码，登记项，按本域不变式维护
	code Code
	// 可安全展示描述，标识，取自可信上下文或原命令
	text string
	// 原因链，登记项，按本域不变式维护
	cause error
}

// Code 返回已登记码；Unknown 无法反查为具体码时返回 Internal。
func (f *Fault) Code() Code { return f.code }

// Error 只暴露可安全展示描述，不拼接原因链原文。
func (f *Fault) Error() string { return f.text }

// Unwrap 保留原因链，供 errors.As／errors.Is 跨层判定，不参与响应序列化。
func (f *Fault) Unwrap() error { return f.cause }

// 以下构造函数是跨层错误流的唯一入口：应用用例、仓储适配与传输层共用。
// 同一业务错误在包装链上保持原码，避免下层冲突被上层误写成服务内部错误。
// New 按已登记码构造错误；未登记码一律收敛为 Internal，不自造编号。
func New(code Code) *Fault {
	if texts[code] == "" {
		return &Fault{code: Internal, text: texts[Internal]}
	}
	return &Fault{code: code, text: texts[code]}
}

// Wrap 只包装，不改码；跨层包装沿用原码便于原键查证与恢复裁决。
// Wrap 以已登记码包装下层错误，原因链不影响对外描述与状态。
func Wrap(code Code, cause error) *Fault {
	f := New(code)
	f.cause = cause
	return f
}

// 取码与取描述分离：传输层据此生成三字段信封与真实 HTTP 状态。
// 裸 error 上抛视为编码缺陷，统一收敛为 Internal，不披露下层文案。
// CodeOf 沿 errors.As 取最先命中的已登记码；裸 error 收敛为 Internal。
func CodeOf(err error) Code {
	var f *Fault
	if errors.As(err, &f) {
		return f.code
	}
	return Internal
}

// MessageOf 返回可安全展示描述；未知错误不披露原因链原文。
func MessageOf(err error) string {
	var f *Fault
	if errors.As(err, &f) {
		return f.text
	}
	return texts[Internal]
}

// 状态推导与响应映射同步：401 由宿主补 WWW-Authenticate，
// 405 无正文并带 Allow，304 无正文，其余失败响应 data 固定为 null。
// Status 由码前三位推导 HTTP 状态，保证 floor(code/1000)==HTTP。
func Status(code Code) int { return int(code) / statusDivisor }

// Registered 只允许码表内的编号，供静态与表驱动用例核对登记口径。
func Registered(code Code) bool {
	// 登记范围与码表双重校验，防止把自造编号或空描述写成正式错误。
	return code >= minimumCode && code <= maximumCode && texts[code] != ""
}

// 启动期诊断文本只写码与描述，不拼请求头、令牌、密钥引用或回跳查询串。
// Describe 返回「码 + 描述」，只用于启动期诊断，不写入响应正文。
func Describe(code Code) string { return fmt.Sprintf("%d %s", code, texts[code]) }
