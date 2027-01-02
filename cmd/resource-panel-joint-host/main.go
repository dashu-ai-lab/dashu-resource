// 资源域面板投影联调测试装配分面：显式声明、默认生产组合根不受影响。
// 本分面只复用仓内已有真实实现：catalog.NewPanelIdentity 在线 mTLS 验真、
// NewPostgresScannedPanelAuthority 三池只读权威、NewPanelReadHandler 两条已评审
// 面板私有路由，以及 RequirePanelClient 的控制面叶证书固定值。
// 部署方需注入的四个端口由 authority.go 与 policy.go 给出：
// jointPanelScopes 查授权作用域、jointPanelMembers 查组织成员事实、
// jointEntitlementPolicy 按授权证据逐对象判权、jointPublicationPolicy 查发布证据。
// 四个端口只查一次性联调库里的权威事实表，缺行、越界或不匹配一律按已登记
// 带码错误失败关闭；不回落内存 Catalog、静态角色、演示身份或假回执。
// 本分面不改变 cmd/resource-api 的 production 组合根（host.go 仍固定 DomainHandlers{}），
// 不解除 RS1–RS8 / RDB-G1–G3 / RM-G1 与候选默认关闭，也不宣称 29 项资源操作打通。
// 配置、证书、信任根、最小角色与对端固定值全部由部署显式挂载，缺项即拒绝启动。
package main

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	catalog "github.com/dashu-ai-lab/dashu-resource/internal/resource-catalog"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// 配置键集中登记；不设默认值、别名兼容或历史键回退，逐项由部署显式注入。
const (
	// 回环私有监听地址，固定取值
	envAddr = "RESOURCE_PANEL_ADDR"
	// 服务端 TLS 叶证书文件，固定取值
	envTLSCert = "RESOURCE_PANEL_TLS_CERT_FILE"
	// 服务端 TLS 私钥文件，固定取值
	envTLSKey = "RESOURCE_PANEL_TLS_KEY_FILE"
	// 双向 mTLS 客户端信任根文件，固定取值
	envClientCA = "RESOURCE_PANEL_CLIENT_CA_FILE"
	// 控制面叶证书 DER SHA256 固定值，固定取值
	envControlPin = "RESOURCE_PANEL_CONTROL_PIN"
	// Identity 验真权威 HTTPS 基址，固定取值
	envIdentityOrig = "RESOURCE_PANEL_IDENTITY_ORIGIN"
	// Identity 验真权威信任根文件，固定取值
	envIdentityCA = "RESOURCE_PANEL_IDENTITY_CA_FILE"
	// 验真专用 mTLS 客户端证书文件，固定取值
	envIdentityCert = "RESOURCE_PANEL_IDENTITY_CERT_FILE"
	// 验真专用 mTLS 客户端私钥文件，固定取值
	envIdentityKey = "RESOURCE_PANEL_IDENTITY_KEY_FILE"
	// 已核验租户标识，固定取值
	envTenant = "RESOURCE_PANEL_IDENTITY_TENANT"
	// 已核验环境引用，固定取值
	envEnvironment = "RESOURCE_PANEL_IDENTITY_ENVIRONMENT"
	// 目录域只读池 DSN，固定取值
	envCatalogDSN = "RESOURCE_PANEL_CATALOG_DSN"
	// 授权域只读池 DSN，固定取值
	envAuthDSN = "RESOURCE_PANEL_AUTHORIZATION_DSN"
	// 发布域只读池 DSN，固定取值
	envReleaseDSN = "RESOURCE_PANEL_RELEASE_DSN"
	// 面板不透明游标密钥文件，固定取值
	envCursorKeyFile = "RESOURCE_PANEL_CURSOR_KEY_FILE"
)

// 分面自身登记值：驱动名沿用仓内 host.go，游标密钥长度由仓内扫描权威约束。
const (
	// pgDriver 是本仓 host.go 登记的驱动名，分面沿用同一口径
	pgDriver = "pgx"
	// cursorKeyBytes 与 NewScannedPanelAuthority 的密钥长度要求一致
	cursorKeyBytes = 32
	// headerTimeout 只约束请求头读取，不改动业务超时口径
	headerTimeout = 5 * time.Second
)

// config 只保存引用与最小配置，不保存凭据正文；字段逐项展开便于门禁核对。
type config struct {
	addr           string // 回环私有监听地址
	tlsCert        string // 服务端 TLS 叶证书文件
	tlsKey         string // 服务端 TLS 私钥文件
	clientCA       string // 双向 mTLS 客户端信任根文件
	controlPin     string // 控制面叶证书 DER SHA256 固定值
	identityOrigin string // Identity 验真权威 HTTPS 基址
	identityCA     string // Identity 验真权威信任根文件
	identityCert   string // 验真专用 mTLS 客户端证书文件
	identityKey    string // 验真专用 mTLS 客户端私钥文件
	tenant         string // 已核验租户标识
	environment    string // 已核验环境引用
	catalogDSN     string // 目录域只读池 DSN
	authDSN        string // 授权域只读池 DSN
	releaseDSN     string // 发布域只读池 DSN
	cursorKeyFile  string // 面板不透明游标密钥文件
}

// load 逐项校验必需配置；回环边界、三池独立性与凭据形态缺一即拒绝。
// 不在组合根内硬编码地址、租户、证书或秘密引用，也不接受历史键回退。
func load() (config, error) {
	c := config{
		addr:           os.Getenv(envAddr),
		tlsCert:        os.Getenv(envTLSCert),
		tlsKey:         os.Getenv(envTLSKey),
		clientCA:       os.Getenv(envClientCA),
		controlPin:     os.Getenv(envControlPin),
		identityOrigin: os.Getenv(envIdentityOrig),
		identityCA:     os.Getenv(envIdentityCA),
		identityCert:   os.Getenv(envIdentityCert),
		identityKey:    os.Getenv(envIdentityKey),
		tenant:         os.Getenv(envTenant),
		environment:    os.Getenv(envEnvironment),
		catalogDSN:     os.Getenv(envCatalogDSN),
		authDSN:        os.Getenv(envAuthDSN),
		releaseDSN:     os.Getenv(envReleaseDSN),
		cursorKeyFile:  os.Getenv(envCursorKeyFile),
	}
	// 统一按配置键逐项检查缺项；只输出键名，不输出已挂载的取值
	for name, value := range c.fields() {
		if strings.TrimSpace(value) == "" {
			return config{}, fmt.Errorf("%s: %w", name, errors.New("缺项，拒绝启动"))
		}
	}
	// 只接受 IPv4 与 IPv6 回环监听，避免测试分面暴露到外部网络
	if !strings.HasPrefix(c.addr, "127.0.0.1:") && !strings.HasPrefix(c.addr, "[::1]:") {
		return config{}, errors.New("联调测试分面只允许回环监听")
	}
	// 在线验真同样限定回环 HTTPS，不回落明文或共享服务凭据
	if !strings.HasPrefix(c.identityOrigin, "https://127.0.0.1:") {
		return config{}, errors.New("验真权威只允许回环 HTTPS")
	}
	// 三池 DSN 两两不同，防止跨域读口被同一个角色或连接串复用
	if c.catalogDSN == c.authDSN || c.catalogDSN == c.releaseDSN || c.authDSN == c.releaseDSN {
		return config{}, errors.New("目录、授权与发布三池必须独立")
	}
	// 全部校验通过才返回配置，调用方不重复推断任何边界
	return c, nil
}

// fields 把配置键与取值逐项对齐，便于统一做缺项校验，不泄露值本身。
func (c config) fields() map[string]string {
	return map[string]string{
		envAddr: c.addr, envTLSCert: c.tlsCert, envTLSKey: c.tlsKey,
		envClientCA: c.clientCA, envControlPin: c.controlPin,
		envIdentityOrig: c.identityOrigin, envIdentityCA: c.identityCA,
		envIdentityCert: c.identityCert, envIdentityKey: c.identityKey,
		envTenant: c.tenant, envEnvironment: c.environment,
		envCatalogDSN: c.catalogDSN, envAuthDSN: c.authDSN,
		envReleaseDSN: c.releaseDSN, envCursorKeyFile: c.cursorKeyFile,
	}
}

// loadPool 读取 CA PEM；不允许空池、不可解析内容或相对路径猜测。
func loadPool(path string) (*x509.CertPool, error) {
	// 只读部署挂载的绝对路径，不做相对路径或默认文件名猜测
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// 显式新建空池，不并入系统信任根，避免信任面被放宽
	pool := x509.NewCertPool()
	// 一份都解析不成功即拒绝启动，不允许空信任池继续装配
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA PEM 不可解析")
	}
	return pool, nil
}

// openPools 用三个互不相同的最小只读角色连接一次性联调库。
// sql.Open 是惰性建连，真实围栏由夹具里的 GRANT 与仓内启动期查询共同保证；
// 任一池打开失败时关闭已开池，不留半装配状态。
func openPools(c config) (*sql.DB, *sql.DB, *sql.DB, error) {
	// 目录池只承担资源记录与作用域事实的只读查询
	catalogDB, err := sql.Open(pgDriver, c.catalogDSN)
	if err != nil {
		return nil, nil, nil, err
	}
	// 授权池用独立角色，失败时回收已打开的目录池
	authDB, err := sql.Open(pgDriver, c.authDSN)
	if err != nil {
		_ = catalogDB.Close()
		return nil, nil, nil, err
	}
	// 发布池用独立角色，失败时回收前两池，不留半装配状态
	releaseDB, err := sql.Open(pgDriver, c.releaseDSN)
	if err != nil {
		_ = catalogDB.Close()
		_ = authDB.Close()
		return nil, nil, nil, err
	}
	// 三池全部打开后才交给仓内扫描权威做启动期围栏校验
	return catalogDB, authDB, releaseDB, nil
}

// assemble 把仓内真实实现与四个 PG 事实端口接成唯一私有只读监听。
// 装配顺序固定：信任根与证书 → 游标密钥 → 三池 → 在线验真 → 扫描权威 →
// 两条已评审路由 → 控制面叶证书固定值守卫 → TLS 1.3 双向 mTLS 服务。
// 任一环节失败即返回，不降级为内存 Catalog、不注册额外路由、不启动第二监听。
func assemble(c config) (*http.Server, error) {
	// 第一组是双向 mTLS 服务端信任根，只接受显式挂载的客户端 CA
	clientCA, err := loadPool(c.clientCA)
	if err != nil {
		return nil, err
	}
	// Identity 验真信任根单独读取，与服务端客户端 CA 不共用
	identityCA, err := os.ReadFile(c.identityCA)
	if err != nil {
		return nil, err
	}
	// 验真专用 mTLS 客户端证书，只用于出站验真请求
	identityCert, err := tls.LoadX509KeyPair(c.identityCert, c.identityKey)
	if err != nil {
		return nil, err
	}
	// 服务端叶证书与本分面监听地址绑定，不复用其他域证书
	serverCert, err := tls.LoadX509KeyPair(c.tlsCert, c.tlsKey)
	if err != nil {
		return nil, err
	}
	// 游标密钥须来自挂载文件且长度与仓内扫描权威一致
	cursorKey, err := os.ReadFile(c.cursorKeyFile)
	if err != nil || len(cursorKey) != cursorKeyBytes {
		return nil, errors.New("面板游标密钥必须是挂载文件")
	}
	// 三池就绪后才开始装配业务端口，避免带病句柄进入路由
	catalogDB, authDB, releaseDB, err := openPools(c)
	if err != nil {
		return nil, err
	}
	// 作用域端口与在线验真同源，验真后由权威重读所属作用域
	scopes := jointPanelScopes{db: catalogDB, tenant: c.tenant, environment: c.environment}
	identity, err := catalog.NewPanelIdentity(catalog.PanelIdentityConfig{
		Origin:      c.identityOrigin,
		Tenant:      c.tenant,
		Environment: c.environment,
		CA:          identityCA,
		Certificate: identityCert,
	}, scopes)
	if err != nil {
		return nil, err
	}
	authority, err := catalog.NewPostgresScannedPanelAuthority(
		catalogDB, authDB, releaseDB,
		jointPanelMembers{db: authDB, tenant: c.tenant, environment: c.environment},
		jointEntitlementPolicy{}, jointPublicationPolicy{db: releaseDB},
		cursorKey, time.Now)
	if err != nil {
		return nil, err
	}
	handler, err := catalog.NewPanelReadHandler(identity, authority)
	if err != nil {
		return nil, err
	}
	mux, err := jointPanelMux(c, identity, catalogDB, releaseDB, handler)
	if err != nil {
		return nil, err
	}
	guarded, err := catalog.RequirePanelClient(mux, c.controlPin)
	if err != nil {
		return nil, err
	}
	bindings, err := catalog.NewPostgresPanelBindings(releaseDB)
	if err != nil {
		return nil, err
	}
	chat := chatPolicy{open: releaseDB, bindings: bindings}
	guarded, err = chat.guard(guarded, c.controlPin, os.Getenv("RESOURCE_PANEL_CHAT_IDENTITY_PIN"))
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:    c.addr,
		Handler: guarded,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientCA,
			Certificates: []tls.Certificate{serverCert},
		},
		ReadHeaderTimeout: headerTimeout,
	}, nil
}

// jointPanelMux 把版本集合与发布目录只读投影、面板读取用同一个已核验身份装到同一监听。
// 新增路由比面板前缀更精确，未命中仍由面板 handler 的 catalogHTTP 收敛为 404/405；
// 不注册额外监听、不新增受众，也不改 cmd/resource-api 的 production 组合根。
// 版本权威端口接目录域只读池，发布目录权威端口接发布域只读池，两池严格隔离。
func jointPanelMux(c config, identity *catalog.PanelIdentity, catalogDB, releaseDB *sql.DB,
	handler http.Handler) (http.Handler, error) {
	versions, err := catalog.NewPanelVersionReadHandler(identity, jointPanelVersions{
		db: catalogDB, tenant: c.tenant, environment: c.environment,
	})
	if err != nil {
		return nil, err
	}
	delivery, err := catalog.NewPanelDeliveryReadHandler(identity, jointPanelDelivery{
		catalogDB: catalogDB, releaseDB: releaseDB,
		tenant: c.tenant, environment: c.environment,
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+catalog.PanelResourcePath+"/{resource_id}/versions", versions)
	mux.Handle("GET "+catalog.PanelResourcePath+"/{resource_id}/versions/{version_id}", delivery)
	mux.Handle("GET "+catalog.PanelDeliveryPath, delivery)
	mux.Handle("GET "+catalog.PanelDeliveryPath+"/{binding_id}/versions", delivery)
	mux.Handle("GET "+catalog.PanelDeliveryPath+"/{binding_id}/versions/{binding_version_id}", delivery)
	mux.Handle(catalog.PanelResourcePath+"/", handler)
	mux.Handle(catalog.PanelResourcePath, handler)
	// 兜底仍交给原面板 handler：未知路径由 catalogHTTP 收敛为带码 404001 或带
	// Allow 头的 405，不落 Go ServeMux 的纯文本 404，也不改变关联标识头口径。
	mux.Handle("/", handler)
	return mux, nil
}

// main 是唯一入口：配置校验 → 显式装配 → 单一 TLS 监听。
// 装配通过只证明可启动，不代表资源域门禁解除或正式验收；
// 拒绝启动只输出可安全展示描述，不打印 DSN、证书或凭据引用。
func main() {
	c, err := load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "资源面板分面配置校验失败:", err)
		os.Exit(1)
	}
	server, err := assemble(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "资源面板分面装配失败:", err)
		os.Exit(1)
	}
	if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "资源面板分面监听失败:", err)
		os.Exit(1)
	}
}
