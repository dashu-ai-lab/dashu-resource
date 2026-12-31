# 开发线证据基线（dashu-resource-dev）

> 按 [design.md](../../../openspec/changes/dashu-resource-dev/design.md) D14 与 [RHA-08](../../../openspec/changes/dashu-resource-dev/specs/resource-host-assembly/spec.md)，只记录开发线静态／隔离证据。证据等级：模拟、真实组件集成、隔离端到端、正式验收四级；本文件的命令输出与台账均为「模拟／静态核对」级，不构成联签、真实联验或生产放行证据。

## 运行环境与冻结基线

| 项 | 值 |
|---|---|
| 采集日期 | 2026-12-31 |
| 本机工具链 | `go version go1.27.5 darwin/arm64` |
| `go.mod` 冻结基线 | `module github.com/dashu-ai-lab/dashu-resource`，`go 1.24.0`，`github.com/jackc/pgx/v5 v5.8.0`（模块名按用户裁决由 `module dashu-resource` 改为完整路径，Go 指令与依赖不变） |
| 同条件复测 | 未具备 `go1.24.0` 工具链，本机结果不冒充同条件复测，登记为阻塞（见 `fixture-blockers.md`） |
| 规划制品 | `openspec/changes/dashu-resource-dev`：proposal／6 个增量规格／design／tasks，4/4 完成 |

## 基线命令输出

### `go -C dashu-resource test ./... -count=1`（exit 0）

```
ok  	dashu-resource/internal/resource-catalog	1.097s
ok  	dashu-resource/internal/workflow-publication	1.183s
```

`go -C dashu-resource test ./... -count=1 -v` 中 `--- SKIP` 计数为 8。跳过用例不作为通过证据，逐项见 `fixture-blockers.md`。

### `go -C dashu-resource vet ./...`（exit 0）

```
(无输出)
```

### `openspec validate dashu-resource-dev --strict`（exit 0）

```
Change 'dashu-resource-dev' is valid
```

### `openspec status --change "dashu-resource-dev"`（exit 0）

```
Progress: 4/4 artifacts complete
[x] proposal  [x] specs  [x] design  [x] tasks
```

## 基线盘点与只读对齐口径（1.5）

| 盘点对象 | 数量／标识 | 口径 |
|---|---|---|
| 逻辑库目录 | `database/cp_catalog/`、`database/cp_delivery/` | 每库恰一份 `schema.sql`；无 `<库名>.sql` 别名、无 `database/` 根级第二套基线；两份评审稿只读对齐、不改写 |
| 库表 | `cp_catalog` 4 表（resource／resource_version／resource_relation／catalog_operation）；`cp_delivery` 5 表（delivery_binding／binding_version／publication_operation／publication_target_receipt／binding_block） | 两库独立库／连接／最小权限角色／本地事务；7 张候选表默认关闭、不进基线 |
| 机器稿 | `openapi.resource-catalog-v1-review.yaml`、`openapi.resource-versions-v1-review.yaml`、`openapi.delivery-v1-review.yaml`、`openapi.workflow-publication-target.v1.yaml` | 4 份只读对齐，覆盖 29 项可核操作；9 项待补机器稿按 `RM-G4` 登记，候选默认关闭 |
| 模块与工具链 | `module github.com/dashu-ai-lab/dashu-resource`、`go 1.24.0` | Go 指令与依赖不变；模块名按用户裁决改为完整路径，本地包 import 一律完整路径；`scripts/static_check.py` 对模块名、完整导入前缀、Go 指令、SQL 唯一入口与别名做静态断言 |

盘点复核命令：`python3 scripts/static_check.py`（含 `gofmt`、本地包 import 完整路径断言、import 依次按 Golang 标准库／业务代码库／第三方库分组且组间空行、行宽／函数长度／注释比例、具名常量、表驱动、禁用 `gomonkey`、SQL 唯一入口、模块名与 Go 指令断言）。

## 最终门禁输出（8.1）

| 门禁命令 | 结果 | 输出摘要 |
|---|---|---|
| `gofmt -l`（34 个变更 Go 文件） | exit 0 | 无输出，全部已格式化 |
| `python3 scripts/static_check.py` | exit 0 | `静态检查通过：34 个变更 Go 文件，database 唯一入口与 go.mod 基线已核对` |
| `go -C dashu-resource test ./... -count=1` | exit 0 | 8 个包全部 `ok`；8 个集成用例仍按 `fixture-blockers.md` 跳过，不作通过证据 |
| `go -C dashu-resource vet ./...` | exit 0 | 无输出 |
| `go -C dashu-resource test -race ./... -count=1` | exit 0 | 8 个包全部 `ok`，无竞态报告 |
| `openspec validate dashu-resource-dev --strict` | exit 0 | `Change 'dashu-resource-dev' is valid` |

`openspec status --change "dashu-resource-dev"` 仍为 `Progress: 4/4 artifacts complete`。行宽 ≤120、函数 ≤80 行、简体中文有效注释 ≥30%、具名常量、表驱动 `t.Run` 与禁用 `gomonkey` 由 `scripts/static_check.py` 断言。缺失外部夹具（隔离 PostgreSQL、跨 Go module 接线、授权只读 MCP、隔离 Higress 多实例、原键恢复、恢复门禁重启、旧代次拒绝）及 arm64 原生 `go1.24.0` 同条件复测精确登记于 `fixture-blockers.md`，不以本机其他工具链结果冒充同条件复测。

## 可重复联调入口与四级证据报告（8.2）

入口为 `python3 scripts/isolated_wire.py`。按 04 §3.1 分五阶段：自动隔离环境、用正式管理接口注册并回读数据、补齐前置流程等待真实回执、覆盖正常／无权／撤权／过期／重复／失败边界、复测与收尾。必需条件只以环境变量名与受管凭据引用名声明，不读取、打印或落盘密钥明文；请求只带 `X-Secret-Ref` 引用名。

边界用例由 `RESOURCE_WIRE_BOUNDARY_PLAN` 指向的夹具计划声明（六类各一项，含方法、路径、期望状态，禁止凭据类请求头），入口逐项真实发起请求并核对状态；前置回执先按资源查原操作，再轮询权威操作查询至终态，超时保持待核对、不换键重发。

当前缺 `RESOURCE_WIRE_BASE_URL`、`RESOURCE_WIRE_SECRET_REF`、`RESOURCE_WIRE_BOUNDARY_PLAN`、`RESOURCE_PANEL_TEST_POSTGRES_DSN` 与 `PANEL_TEST_CONTROL_WIRE=1`，入口以 exit 2 输出「联调入口未开放」并登记阻塞，不发起网络调用、不以 `t.Skip` 或模拟回执冒充真实回执。报告按「模拟／真实组件集成／隔离端到端／正式验收」四级标注：本轮仅具备「模拟」级静态核对，其余三级由责任域给出首份交付物；静态核对不写成联签、真实联验或放行证据。

## 设计侧判据核对（8.3）

| 编号 | 状态 | 差异 | 责任域 |
|---|---|---|---|
| `RS1` | `GATE_PENDING` | 逐操作受众、动作与权限动作登记单缺签认 | 资源管理、控制面、Identity、统一权限 |
| `RS2` | `GATE_PENDING` | 幂等键值域与保留窗口摘要向量尚未给出 | 资源目录、发布、评测、接口规范 |
| `RS3` | `GATE_PENDING` | 初稿直达响应头 Schema 与跨端续办证据缺签认 | 资源目录、控制面、桌面／Web |
| `RS4` | `GATE_PENDING` | 负责人集合迁移与治理命令原子性缺首份清单 | 资源目录、审批域、统一权限 |
| `RS5` | `GATE_PENDING` | 四类证据 Schema 与必需入口覆盖规则待补 | 发布域、控制面、桌面／Web |
| `RS6` | `GATE_PENDING` | 阻断修订承载与恢复门禁顺序缺逐入口实证 | 发布域、权限权威、源系统 |
| `RS7` | `GATE_PENDING` | 9 项机器稿、43 项索引字段与增量投影待补 | 资源目录、发布、评测、Definition、接口规范 |
| `RS8` | `GATE_PENDING` | 真实联验、隔离多实例与同条件复测缺首份交付物 | 各责任域与运维 |
| §6 五列·登记 | `GATE_PENDING` | 缺正式管理接口注册与回读的隔离环境实证 | 资源目录、控制面 |
| §6 五列·确切版本读回 | `GATE_PENDING` | 缺锁定版本与摘要的真实目标读回轨迹 | 资源目录、发布域 |
| §6 五列·发布生效 | `GATE_PENDING` | 缺指针提交与普通入口确认的三类分组实证 | 发布域、运维 |
| §6 五列·真实消费 | `GATE_PENDING` | 缺真实入口调用与逐次核权回执 | 运行方、源系统 |
| §6 五列·撤权拒绝 | `GATE_PENDING` | 缺停用／封禁／撤权后旧凭据直达拒绝轨迹 | 验收方、统一权限、源系统 |
| `R-S1` | `GATE_PENDING` | 零编辑写请求与单侧写入轨迹待补 | 资源目录、发布域 |
| `R-S2` | `GATE_PENDING` | 封存未知时 69／70 零调用证据待补 | 资源目录、发布域 |
| `R-S3` | `GATE_PENDING` | 只读不可变目标零写入与实际读回轨迹待补 | 发布域、目标侧 |

> 以上逐项只输出状态／差异／责任域，台账仍为 `GATE_PENDING`，无条目被提级或勾选；静态核对不写成联签、真实联验或放行证据。

## 证据等级说明

| 等级 | 本轮是否具备 | 说明 |
|---|---|---|
| 模拟 | 具备 | 仓内单测、静态检查脚本与台账断言；覆盖默认关闭、未知路径与结构错误 |
| 真实组件集成 | 不具备 | `RESOURCE_PANEL_TEST_POSTGRES_DSN` 等外部夹具缺失，8 个用例跳过 |
| 隔离端到端 | 不具备 | 无隔离 Higress 多实例、授权只读 MCP、恢复门禁重启与旧代次拒绝的真实轨迹 |
| 正式验收 | 不具备 | `RS1`–`RS8`、`RM-G1`–`RM-G5`、`RDB-G1`–`G3`、`R-S1`–`R-S3` 与 §6 交付用例仍 `GATE_PENDING` |

静态校验、隔离测试与 `openspec validate --strict` 只证明材料满足工具校验，不提级证据、不解除门禁；归档 ≠ 解除 ≠ 启用。
