package main

import (
	"database/sql"
	"net/http"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// 该项登记值，固定取值，口径以正式文档为准
const pgxDriver = "pgx"

// 宿主装配只做三件事：按目录注册可核操作、注入窄端口适配器、启动唯一监听。
// 三个逻辑模块在同一进程内经调用方定义的应用端口交互，
// 不调用自身 HTTP、不配环回地址、不注册独立 Nacos 服务、
// 不访问对方仓储、不共享数据库连接或写角色、不持本域事务等待外部调用。
// 组内应用端口与对外 API 执行同一业务验证，不因内部调用跳过验权或原键查证。
// 目录的 40 项宿主操作与 26 项公开映射只是装配依据；
// 实际注册集合由候选开关与契约状态过滤，当前为 29 项可核操作。
// 候选、§6 三项增量与 9 项待补机器稿不进路由表，
// 不生成生产客户端、不投影到公开控制面、不新增公开路由或旧别名。
// GET /catalog 使用独立运行受众，与管理目录受众不互为别名；
// GET /internal/v1/diagnostic-links?domain=... 是唯一诊断入口，
// 按逻辑模块精确验权，不聚合扫库，也不计入 40 项宿主操作。
// 未装配真实适配器的操作一律返回已登记依赖错误并失败关闭，
// 不回落内存 fixture、演示身份、静态开发 token 或缓存正向许可。
// 两库连接为惰性建连，角色围栏由配置校验保证互不相同；
// 空库初始化、角色重授与回填属 RDB-G1–G3 门禁，本装配不执行。
// 未知路径返回 404001，错误方法返回 405 无正文带 Allow，
// 失败响应 data:null，每入口唯一 X-Request-ID 与 no-store 由公共线规写入。
// 重启、租约、执行代次与未决操作恢复由领域用例各自持有，
// 宿主不清除已知未决事实、不换键重发、不把装配成功写成业务成功。

// 候选与门禁台账由 docs/gate-pending.md 与 docs/conflict-register.md 持有。
// 11 项候选、§6 三项增量、9 项待补机器稿、RS1–RS8、RM-G1–G5、
// RDB-G1–G3 与 R-S1–R-S3 一律默认关闭或 GATE_PENDING，
// 宿主不设开关、不自行编号、不推定冻结值、不提级台账状态。
// 六类冲突（归属、方案命名与目录、协议、门禁、历史证据、版本状态）
// 逐条登记登记内容、默认阻断、责任域与所需证据；
// 已裁决的 schema.sql 唯一入口优先于「原则上以技术方案文档为准」的一般口径。
// 02 §1、技术方案 §5 与 dashu-ai-services 迁移前拓扑的路径表述只登记不改写。
// 技术方案 §1 的 2026-12-26 资源流程精简提案与初稿直达响应头未联签前不启用；
// 三份模块附件仍为评审稿，字段与报文唯一正文归附件。
// 装配只交付开发线实现口径与可复验证据，证据按模拟、真实组件集成、
// 隔离端到端、正式验收四级标注；模拟级用例不得冒充真实入口实证。
// 缺真实组件夹具、go1.24.0 同条件复测、arm64 原生复测与责任域联签，
// 一律按 docs/fixture-blockers.md 单列阻塞，不提级证据、不勾选销项。
// 质量门禁只作用于新增或修改的手写 Go 代码：gofmt、120 列、80 行函数、
// 简体中文有效注释 30%、具名常量、表驱动 t.Run 与禁用运行时打桩。
// go test ./... -count=1、go vet ./...、go test -race ./... 与
// openspec validate dashu-resource-dev --strict 为开发线门禁，
// 静态校验、隔离测试与严格校验不作责任域联签、真实联验或生产放行证据。
// 组合根通过启动校验只证明可装配，不等于放行；
// 归档 ≠ 解除 ≠ 启用，6 个增量规格不并入 openspec/specs/ 主规格。
// 与正式文档、机器稿或清单状态不一致时按 D11 登记差异，
// 不以实现反推规范、不静默改写正文、不新增兼容别名。

// DomainHandlers 由应用端口注入，三个逻辑模块共用一个私有监听。
// 未装配真实适配器的操作一律失败关闭，不回落内存 fixture 或演示数据。
type DomainHandlers struct {
	// 目录，登记项，按本域不变式维护
	Catalog http.Handler
	// 发布域，登记项，按本域不变式维护
	Delivery http.Handler
	// 评测，登记项，按本域不变式维护
	Evaluation http.Handler
}

// 运行受众、管理目录受众与执行许可三者互不替代，
// GET /catalog 的 ETag 只在同授权范围重验后才允许 304。
// 目录快照、tool_keys 与目录过滤都不授予执行权限，
// 实际调用按当前主体、对象、作用域、绑定和阻断逐次判权。
// Host 是唯一组合根的产物：单一监听、单一 ServeMux、两库独立连接。
// 不登记权限动作、不注册候选、不生成放行证据；装配通过只证明可启动。
type Host struct {
	// 监听地址，标识，取自可信上下文或原命令
	addr string
	// 路由，集合，按本域事务边界维护
	mux *http.ServeMux
	// 目录数据库连接，集合，按本域事务边界维护
	catalogDB *sql.DB
	// 发布域数据库连接，集合，按本域事务边界维护
	deliveryDB *sql.DB
}

// failClosed 返回已登记依赖错误，禁止用假数据或旧许可冒充业务结果。
func failClosed(w http.ResponseWriter, _ *http.Request) {
	if err := contract.CommonHeaders(w); err != nil {
		contract.WriteFault(w, err)
		return
	}
	contract.WriteFault(w, specconst.New(specconst.DependencyDown))
}

func domainHandler(h http.Handler) http.Handler {
	if h != nil {
		return h
	}
	return http.HandlerFunc(failClosed)
}

// newHost 按目录的 29 项可注册操作分域注册；候选只在台账登记、不进路由表。
// 诊断入口单独注册并按逻辑模块精确验权，不聚合扫库。
func newHost(cfg Config, handlers DomainHandlers, catalogDB, deliveryDB *sql.DB) (*Host, error) {
	h := &Host{addr: cfg.ListenAddr, mux: http.NewServeMux(), catalogDB: catalogDB, deliveryDB: deliveryDB}
	byDomain := map[contract.Domain]http.Handler{
		contract.DomainCatalog:  domainHandler(handlers.Catalog),
		contract.DomainDelivery: domainHandler(handlers.Delivery),
		contract.DomainEval:     domainHandler(handlers.Evaluation),
	}
	for _, op := range contract.Registered() {
		handler, ok := byDomain[op.Domain]
		if !ok {
			return nil, specconst.New(specconst.Internal)
		}
		h.mux.Handle(op.Method+" "+op.Path, handler)
	}
	h.mux.Handle(contract.Diagnostic().Method+" "+contract.Diagnostic().Path, http.HandlerFunc(failClosed))
	return h, nil
}

// Handler 统一写公共头，并把未知路径与错误方法收敛为正式错误码。
func (h *Host) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler, pattern := h.mux.Handler(r)
		if pattern == "" {
			if err := contract.CommonHeaders(w); err != nil {
				contract.WriteFault(w, err)
				return
			}
			contract.WriteFault(w, specconst.New(specconst.NotFound))
			return
		}
		handler.ServeHTTP(w, r)
	})
}

// Addr 返回唯一私有监听地址，供启动与配置校验分面核对。
func (h *Host) Addr() string { return h.addr }

// Serve 只启动一个私有业务监听，不按模块另开地址或注册独立服务发现。
func (h *Host) Serve() error { return http.ListenAndServe(h.addr, h.Handler()) }

// assemble 只注入真实适配器：两库独立连接与最小权限角色围栏。
// sql.Open 是惰性建连，--check-config 不会触碰网络或回落演示适配器。
func assemble(cfg Config) (*Host, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	catalogDB, err := sql.Open(pgxDriver, cfg.CatalogDSN)
	if err != nil {
		return nil, specconst.Wrap(specconst.DatabaseDown, err)
	}
	deliveryDB, err := sql.Open(pgxDriver, cfg.DeliveryDSN)
	if err != nil {
		_ = catalogDB.Close()
		return nil, specconst.Wrap(specconst.DatabaseDown, err)
	}
	return newHost(cfg, DomainHandlers{}, catalogDB, deliveryDB)
}
