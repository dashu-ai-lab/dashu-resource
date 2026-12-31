package main

import (
	"fmt"
	"os"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 组合根只接受可信配置：租户、环境、主体与受众由可信身份上下文给出，
// 不读请求头、不接受受众自报值、不以 OpenAPI 安全方案名推定受众。
// 秘密以引用形式给出，证书、CA、DSN 与角色围栏的值不进日志或诊断文本；
// 诊断只输出缺失字段的环境变量名，便于按责任域补齐条件。
// 两库各自独立连接、独立最小权限角色、独立证书固定值，
// 任一相同即视为共享写角色或跨库连接，启动前拒绝，不形成跨域事务。
// 候选开关不进入配置：11 项候选、§6 三项增量、初稿直达响应头与
// 9 项待补机器稿一律默认关闭，配置试图启用也不产生开关或路由。
// --check-config 分面只做 Load 与 Validate，惰性建连不触碰网络，
// 不加载 fixture、不注入演示身份、不生成静态开发 token。
// 启动拒绝统一携带已登记六位码与可安全展示描述；原因链只留进程内诊断，
// 不把 DSN、证书内容或远端错误原文写进对外文本。
// 装配通过不等于放行：不登记权限动作、不冻结契约、不写生产放行证据。
// 后续若补齐逐操作受众与动作登记，也须按 RS1／RM-G1 由责任域给出首份交付物，
// 本组合根不自行编号、不推定冻结值、不提级 GATE_PENDING 台账。

// Config 只含可信配置引用，不接受请求头自报的租户、环境、主体或受众。
// 秘密以引用形式给出，证书与 DSN 路径不得写入日志、响应或诊断文本。
type Config struct {
	// 环境，标识，取自可信上下文或原命令
	Environment string
	// Listen监听地址，标识，取自可信上下文或原命令
	ListenAddr string
	// 受众目录，标识，取自可信上下文或原命令
	AudienceRegistry string
	// 权威Dir，标识，取自可信上下文或原命令
	AuthorityDir string
	// 该项登记值，标识，取自可信上下文或原命令
	MTLSCert string
	// mTLS键，标识，取自可信上下文或原命令
	MTLSKey string
	// 该项登记值，标识，取自可信上下文或原命令
	MTLSCA string
	// 密钥引用，标识，取自可信上下文或原命令
	SecretRef string
	// 目录连接串，标识，取自可信上下文或原命令
	CatalogDSN string
	// 目录角色，标识，取自可信上下文或原命令
	CatalogRole string
	// 目录角色固定串，标识，取自可信上下文或原命令
	CatalogPin string
	// 发布域连接串，标识，取自可信上下文或原命令
	DeliveryDSN string
	// 发布域角色，标识，取自可信上下文或原命令
	DeliveryRole string
	// 发布域角色固定串，标识，取自可信上下文或原命令
	DeliveryPin string
}

// requiredFields 是 production 装配的强制校验清单，缺任一项即拒绝启动。
// 受众与动作登记、mTLS 证书、秘密引用、权威目录与两库角色围栏互不替代。
var requiredFields = []struct {
	env string
	get func(Config) string
}{
	{"RESOURCE_ENVIRONMENT", func(c Config) string { return c.Environment }},
	{"RESOURCE_PRIVATE_LISTEN", func(c Config) string { return c.ListenAddr }},
	{"RESOURCE_AUDIENCE_REGISTRY", func(c Config) string { return c.AudienceRegistry }},
	{"RESOURCE_AUTHORITY_DIR", func(c Config) string { return c.AuthorityDir }},
	{"RESOURCE_MTLS_CERT", func(c Config) string { return c.MTLSCert }},
	{"RESOURCE_MTLS_KEY", func(c Config) string { return c.MTLSKey }},
	{"RESOURCE_MTLS_CA", func(c Config) string { return c.MTLSCA }},
	{"RESOURCE_SECRET_REF", func(c Config) string { return c.SecretRef }},
	{"RESOURCE_CATALOG_POSTGRES_DSN", func(c Config) string { return c.CatalogDSN }},
	{"RESOURCE_CATALOG_ROLE", func(c Config) string { return c.CatalogRole }},
	{"RESOURCE_CATALOG_PIN", func(c Config) string { return c.CatalogPin }},
	{"RESOURCE_DELIVERY_POSTGRES_DSN", func(c Config) string { return c.DeliveryDSN }},
	{"RESOURCE_DELIVERY_ROLE", func(c Config) string { return c.DeliveryRole }},
	{"RESOURCE_DELIVERY_PIN", func(c Config) string { return c.DeliveryPin }},
}

// Load 从可信环境读取配置；不设候选开关，也不提供内存 fixture 开关。
func Load(getenv func(string) string) Config {
	return Config{
		Environment: getenv("RESOURCE_ENVIRONMENT"), ListenAddr: getenv("RESOURCE_PRIVATE_LISTEN"),
		AudienceRegistry: getenv("RESOURCE_AUDIENCE_REGISTRY"), AuthorityDir: getenv("RESOURCE_AUTHORITY_DIR"),
		MTLSCert: getenv("RESOURCE_MTLS_CERT"), MTLSKey: getenv("RESOURCE_MTLS_KEY"),
		MTLSCA: getenv("RESOURCE_MTLS_CA"), SecretRef: getenv("RESOURCE_SECRET_REF"),
		CatalogDSN: getenv("RESOURCE_CATALOG_POSTGRES_DSN"), CatalogRole: getenv("RESOURCE_CATALOG_ROLE"),
		CatalogPin:  getenv("RESOURCE_CATALOG_PIN"),
		DeliveryDSN: getenv("RESOURCE_DELIVERY_POSTGRES_DSN"), DeliveryRole: getenv("RESOURCE_DELIVERY_ROLE"),
		DeliveryPin: getenv("RESOURCE_DELIVERY_PIN"),
	}
}

// MissingFields 返回缺失或破坏独立归属的配置字段名，只用于启动期诊断。
// 两库 DSN、最小权限角色与证书固定值必须各不相同，防止共享写角色与跨库连接。
func (c Config) MissingFields() []string {
	missing := make([]string, 0, len(requiredFields))
	for _, field := range requiredFields {
		if field.get(c) == "" {
			missing = append(missing, field.env)
		}
	}
	if c.CatalogDSN != "" && c.CatalogDSN == c.DeliveryDSN {
		missing = append(missing, "RESOURCE_DELIVERY_POSTGRES_DSN(与目录库相同)")
	}
	if c.CatalogRole != "" && c.CatalogRole == c.DeliveryRole {
		missing = append(missing, "RESOURCE_DELIVERY_ROLE(与目录角色相同)")
	}
	if c.CatalogPin != "" && c.CatalogPin == c.DeliveryPin {
		missing = append(missing, "RESOURCE_DELIVERY_PIN(与目录证书固定值相同)")
	}
	return missing
}

// Validate 以已登记错误码与可安全展示描述拒绝非法配置，不回落演示适配器。
func (c Config) Validate() error {
	missing := c.MissingFields()
	if len(missing) == 0 {
		return nil
	}
	return specconst.Wrap(specconst.Internal, fmt.Errorf("启动配置不完整: %d 项", len(missing)))
}

// loadFromEnv 是生产组合根的真实配置入口，不读候选开关或测试夹具。
func loadFromEnv() Config { return Load(os.Getenv) }
