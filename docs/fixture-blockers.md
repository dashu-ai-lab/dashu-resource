# 夹具阻塞与证据边界（dashu-resource-dev）

> 按 [design.md](../../../openspec/changes/dashu-resource-dev/design.md) D14 与 [RHA-08](../../../openspec/changes/dashu-resource-dev/specs/resource-host-assembly/spec.md)，精确登记缺失条件；`t.Skip` 不当作通过，不以本机其他 Go 版本结果冒充 `go1.24.0` 同条件复测。

## 跳过的集成用例（`go test ./... -count=1 -v`，共 8 项）

| 用例 | 文件与行 | 缺失条件 | 证据等级／阻塞 |
|---|---|---|---|
| `TestPostgresPanelDirectGrantAndPublication` | `internal/resource-catalog/panel_access_test.go:75` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPostgresPanelEntitlements` | `internal/resource-catalog/panel_access_test.go:187` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPostgresPanelCatalog` | `internal/resource-catalog/panel_postgres_test.go:105` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPostgresPanelRelease` | `internal/resource-catalog/panel_release_test.go:35` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPostgresExecutionReleaseFences` | `internal/resource-catalog/panel_release_test.go:207` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPostgresPanelSearch` | `internal/resource-catalog/panel_search_test.go:175` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |
| `TestPanelResourceControlWire` | `internal/resource-catalog/panel_test.go:484` | `PANEL_TEST_CONTROL_WIRE=1`（跨 Go module 联调） | 隔离端到端；阻塞，缺相邻模块接线 |
| `TestPostgresWorkflowVersions` | `internal/resource-catalog/workflow_version_postgres_test.go:9` | `RESOURCE_PANEL_TEST_POSTGRES_DSN` | 真实组件集成；阻塞，缺隔离 PostgreSQL |

## 工具链与真实环境阻塞

| 阻塞项 | 现状 | 默认处置 | 责任域／门禁 |
|---|---|---|---|
| `go1.24.0` 同条件复测 | 本机 `go1.27.5 darwin/arm64`，`go.mod` 冻结 `go 1.24.0` | 输出只记本机版本，不冒充同条件复测 | 发布责任域；`RM-G5` |
| arm64 原生同条件复测 | 未开展 | 单列阻塞、不勾销项 | 验收方；`RM-G5` |
| 两份 `schema.sql` 空库初始化与角色重授 | 「评审稿，非冻结」，未执行 | 只读对齐，不执行空库初始化／回填 | DBA、数据责任人；`RDB-Q4`／`RDB-G1`–`G3` |
| 授权只读 MCP、隔离 Higress 多实例、恢复门禁重启、原键恢复、旧代次拒绝 | 无真实组件与调用轨迹 | 只作设计侧判据核对，不提级 | 各责任域与运维；`RS8`／`RM-G5` |
| 旧凭据直达的 §6 用例（停用／封禁／撤权后以旧地址及旧凭据发起新调用） | 无真实源端调用轨迹与逐入口拒绝回执 | 验收线阻塞，不开放直连、不改台账状态；源端不能强制时改受管入口 | 正式验收；验收方、源系统、统一权限；`RS8`／`RM-G5` |
| 逐操作受众／动作登记单、权限动作登记、增量 OpenAPI 与身份／错误投影 | 未联签、9 项待补机器稿 | 候选默认关闭，不生成客户端 | 契约联签方；`RS1`／`RS7`／`RM-G1`／`RM-G4` |

## §4.5 图与 §7 验收判据的设计侧用例

| 用例 | 状态 | 差异 | 责任域 | 证据等级 |
|---|---|---|---|---|
| 解除最后一条阻断 | `GATE_PENDING` | 缺逐入口实际拒绝回执与恢复门禁重启实证 | 发布域、权限权威、源系统；`RS6`／`RM-G5` | 模拟（静态判据核对） |
| 直连旧凭据 | `GATE_PENDING` | 缺停用／封禁／撤权后真实源端新调用轨迹 | 验收方、源系统、统一权限；`RS8`／`RM-G5` | 模拟（静态判据核对） |
| 灰度漂移回滚 | `GATE_PENDING` | 缺隔离 Higress 多实例与目标侧调用轨迹 | 发布域、运维；`RS8`／`RM-G5` | 模拟（静态判据核对） |
| 旧代次拒绝 | `GATE_PENDING` | 缺原键恢复、旧代次迟交回执与同条件复测 | 发布域、运维；`RS8`／`RM-G5` | 模拟（静态判据核对） |

> 以上只作状态／差异／责任域与证据等级登记；静态核对不写成联签、真实联验或生产放行证据。

## 复核方式

运行 `go -C dashu-resource test ./... -count=1 -v | grep -- '--- SKIP'` 与 `python3 scripts/static_check.py` 可复核本台账；补齐条件后须按四级证据重新标注并写入 `evidence-baseline.md`，静态核对不替代真实联验或生产放行。
