package contract

// 本文件只实现传输层的报文写入，不承载领域规则或业务状态。
// 三字段信封是唯一对外形状：code 为已登记六位码或 0，message 为可安全展示描述，
// data 在失败时固定为 null，不把原因链、令牌、密钥引用或探测凭证写入正文。
// 每入口新建 X-Request-ID，客户端自报的同名头只作回显候选、不参与身份判定；
// W3C traceparent／tracestate 仅作诊断元数据，不参与授权、幂等或选路。
// Cache-Control: no-store 覆盖成功、失败、304 与 405 的全部响应，
// 401 补 WWW-Authenticate: Bearer，405 无正文并带 Allow，304 无正文。
// 失败时删除可能残留的 ETag 与 Location，避免把旧目录或旧地址交给客户端。
// 状态码由码前三位推导，保证 floor(code/1000)==HTTP；传输层只取码映射，
// 不从文案猜码、不自造编号、不把裸 error 包装成其它业务码。
// 依赖不可用时按 503001–503004／504001 分类失败关闭；
// 审核、权限、目标读回或源端事实不可核验时都不返回假数据或空列表。
// 201／202 的 Location 由具体业务用例设置，指向持久对象或权威操作查询，
// 本传输层不生成 ID、不把 202 写成执行成功、不把 304 当成授权通过。
// 严格解码、载荷与分页上限、幂等键与条件头判定不在此处，
// 由领域入口按逐接口线规执行，拒绝时不得触发任何业务写入。
// 日志只记录请求号与关键结构字段；技术 Trace 与业务审计分开，
// 认证凭据、回跳查询串、提示词全文与个人数据正文不进日志或追踪属性。
// 以上线规以领域公共约定、API 主分册 §1 与错误码规范 V1.2 为唯一正文，
// 与机器稿或附件状态不一致时登记差异，不以代码反推规范。

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 请求头请求标识，固定取值，口径以正式文档为准
	headerRequestID = "X-Request-ID"
	// 请求头缓存，固定取值，口径以正式文档为准
	headerCache = "Cache-Control"
	// 请求头允许，固定取值，口径以正式文档为准
	headerAllow = "Allow"
	// 该项登记值，固定取值，口径以正式文档为准
	noStore = "no-store"
	// 请求标识字节数，固定取值，口径以正式文档为准
	requestIDBytes = 16
)

// Envelope 是平台三字段信封；失败响应 data 固定为 null。
// 描述只取 specconst 的可安全展示文案，不拼原因链、令牌或探测凭证。
type Envelope struct {
	// 码，登记项，按本域不变式维护
	Code int `json:"code"`
	// 描述，登记项，按本域不变式维护
	Message string `json:"message"`
	// 数据，登记项，按本域不变式维护
	Data any `json:"data"`
}

// NewRequestID 为每入口生成不可由客户端自报值替代的关联标识。
// 生成失败时返回错误，由调用方失败关闭，不用固定字符串兜底。
func NewRequestID() (string, error) {
	buf := make([]byte, requestIDBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", specconst.Wrap(specconst.Internal, err)
	}
	return hex.EncodeToString(buf), nil
}

// CommonHeaders 写入每入口唯一请求号与禁用缓存头；追踪头仅作诊断。
func CommonHeaders(w http.ResponseWriter) error {
	id, err := NewRequestID()
	if err != nil {
		return err
	}
	w.Header().Set(headerRequestID, id)
	w.Header().Set(headerCache, noStore)
	return nil
}

// WriteSuccess 按三字段信封写成功响应，不改写已设置的 Location 与 ETag。
func WriteSuccess(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{Code: 0, Message: "success", Data: data})
}

// WriteFault 从带码错误取状态与描述，保证 floor(code/1000)==HTTP。
// 401／405／304 例外在此统一处理，失败时删除可能残留的 ETag 与 Location。
func WriteFault(w http.ResponseWriter, err error) {
	code := specconst.CodeOf(err)
	status := specconst.Status(code)
	if code == specconst.Unauthorized || code == specconst.Expired {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if status == http.StatusNotModified || status == http.StatusMethodNotAllowed {
		w.Header().Del("ETag")
		w.Header().Del("Location")
		w.WriteHeader(status)
		return
	}
	w.Header().Del("ETag")
	w.Header().Del("Location")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{Code: int(code), Message: specconst.MessageOf(err), Data: nil})
}

// MethodNotAllowed 写 405 无正文并带 Allow，不泄露业务数据。
func MethodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set(headerAllow, allowed)
	w.WriteHeader(http.StatusMethodNotAllowed)
}
