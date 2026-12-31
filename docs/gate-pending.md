# 候选开关与 GATE_PENDING 台账（dashu-resource-dev）

> 按 [design.md](../../../openspec/changes/dashu-resource-dev/design.md) D3／D5／D14 与 [RHA-05](../../../openspec/changes/dashu-resource-dev/specs/resource-host-assembly/spec.md) 建立。状态只取 `默认关闭` 或 `GATE_PENDING`；候选不挂载、不注册、不生成生产客户端；台账不因代码交付提级、不勾选销项。静态校验、隔离测试与 `openspec validate --strict` 不作责任域联签、真实联验或生产放行证据。

## 1. 11 项候选（§2 宿主目录）

| 条目 | 类别 | 状态 | 默认阻断 | 责任域 |
|---|---|---|---|---|
| `POST /internal/v1/evaluation-datasets` | 新私有候选 | 默认关闭 | 不注册、不生成客户端 | 评测、接口规范；`RM-G4` |
| `GET /internal/v1/evaluation-datasets/{dataset_id}` | 新私有候选 | 默认关闭 | 不注册；确切版本读回待补 | 评测；`RM-G4` |
| `POST /internal/v1/evaluation-policies` | 新私有候选 | 默认关闭 | 不注册；阈值口径待补 | 评测、接口规范；`RM-G4` |
| `GET /internal/v1/evaluation-policies/{policy_id}` | 新私有候选 | 默认关闭 | 不注册 | 评测；`RM-G4` |
| `POST /internal/v1/evaluation-runs` | 新私有候选 | 默认关闭 | 不注册；原键值域与窗口待补 | 评测、接口规范；`RM-G2/G4` |
| `GET /internal/v1/evaluation-runs/{run_id}` | 新私有候选 | 默认关闭 | 不注册；状态枚举待补 | 评测；`RM-G4` |
| `POST /internal/v1/evaluation-runs/{run_id}/results` | 新私有候选 | 默认关闭 | 不注册；样本绑定待补 | 评测；`RM-G4` |
| `GET /internal/v1/evaluation-evidence/{evidence_id}` | 新私有候选 | 默认关闭 | 不注册；证据读回待补 | 评测、发布域；`RM-G4` |
| `GET /internal/v1/active-bindings` | 交接增量候选 | 默认关闭 | 不注册；三字段投影与独立受众待补 | 发布域、公共约定；`RM-G4` |
| `POST /internal/v1/workflow-publication-targets/resolve` | 交接增量候选 | 默认关闭 | 不注册；目标解析待补 | 发布域、Definition；`RM-G4` |
| `POST /internal/v1/workflow-publication-operations/lookup` | 交接增量候选 | 默认关闭 | 不注册；原操作查证待补 | 发布域、Definition；`RM-G4` |

## 2. §6 三项增量提案与初稿直达响应头

| 条目 | 类别 | 状态 | 默认阻断 | 责任域 |
|---|---|---|---|---|
| `GET/PATCH /internal/v1/resources/{resource_id}/owners` | 负责人集合增量 | 默认关闭 | 单值 `owner_ref` 不改义；集合入口不注册、不投影公开 | 资源目录、审批域、统一权限；`RS4`／`RM-G2` |
| `activation_evidence`（四类回执） | 运行证据增量 | 默认关闭 | 只作私有操作详情候选分组，不新增正式公开状态枚举 | 发布域、控制面、桌面／Web；`RS5`／`RM-G3` |
| `POST /internal/v1/delivery-bindings/{binding_id}/blocks/{block_id}/restorations` | 解除并验证恢复 | 默认关闭 | 门禁未确认不请求解除；不解除企业封禁或员工撤权 | 发布域、权限权威、源系统；`RS6`／`RM-G3` |
| `X-Initial-Version-ID`（私有 `201` 可附，公开 44 透传） | 初稿直达响应头 | 默认关闭 | 未联签不启用、不投影公开；无头走 49→51，有头直读 51，不猜版本 | 资源目录、控制面、桌面／Web；`RS3`／`RM-G2` |
| 2026-12-26 资源流程精简提案 | 待联合评审 | 默认关闭 | 已批准服务边界与生产门禁不变，初稿直达响应头未联签前不启用 | 联合评审方、资源目录、发布域 |

## 3. 9 项待补机器稿与逐接口线规

| 条目 | 状态 | 默认阻断 | 责任域 |
|---|---|---|---|
| 8 项 AI 评测私有候选机器稿 | `GATE_PENDING` | 请求／响应 Schema、`201` 与 `Location`、固定示例与错误表待补；占位表不作冻结基线 | 评测、接口规范；`RM-G4` |
| `GET /internal/v1/active-bindings` 机器稿 | `GATE_PENDING` | 三字段投影、独立受众、`lane_key` 缺省与阻断门禁分离待补 | 发布域、公共约定；`RM-G4` |
| 43 项索引逐项字段／错误表与典型失败响应 | `GATE_PENDING` | 标「待定」的条目不作开发冻结或验收基线，不自造六位编号 | 接口规范、资源管理；`RM-G4` |
| 增量 OpenAPI 与身份／错误投影 | `GATE_PENDING` | 405/401/304 例外与 `X-Governance-Delegation`／`traceparent` 投影待补 | 接口规范、Identity、控制面；`RM-G4` |

## 4. 送审口径与门禁编号

| 编号 | 内容 | 状态 | 责任域／首份交付物 |
|---|---|---|---|
| `RS1` | 逐操作受众、动作、mTLS 叶证书绑定与权限动作登记 | `GATE_PENDING` | 资源管理、控制面、Identity、统一权限：登记单与撤权／故障结果 |
| `RS2` | 幂等键长度、保留窗口与来源（16–128 vs 评测 1–128） | `GATE_PENDING` | 资源目录、发布、评测、接口规范：键值域、摘要向量与重放验权 |
| `RS3` | `X-Initial-Version-ID` 私有可附与公开透传 | `GATE_PENDING` | 资源目录、控制面、桌面／Web：候选头 Schema 与跨端续办证据 |
| `RS4` | 负责人集合与单值契约兼容、迁移与并发 | `GATE_PENDING` | 资源目录、审批域、统一权限：治理命令原子性与补位清单 |
| `RS5` | `activation_evidence` 四类回执与 `SUCCEEDED` 门槛 | `GATE_PENDING` | 发布域、控制面、桌面／Web：覆盖规则与旧客户端兼容 |
| `RS6` | `restorations` 阻断修订承载与恢复门禁顺序 | `GATE_PENDING` | 发布域、权限权威、源系统：逐入口门禁确认与原权威解除证据 |
| `RS7` | 9 项机器稿、43 项索引详细规格、增量 OpenAPI 与投影 | `GATE_PENDING` | 资源目录、发布、评测、Definition、接口规范：逐项 Schema 与兼容测试 |
| `RS8` | 真实联验与放行（只读 MCP 撤权、隔离 Higress 多实例、原键恢复、恢复门禁重启、旧代次拒绝） | `GATE_PENDING` | 各责任域与运维：隔离环境、目标调用轨迹、实际读回与同条件复测 |
| `RM-G1` | 身份与受众登记（RS1） | `GATE_PENDING` | 逐操作受众值、动作枚举、委托签发验真、权限动作登记单 |
| `RM-G2` | 原键、修订与条件线规（RS2/RS3/RS4） | `GATE_PENDING` | 摘要双端向量与保留窗口、候选头 Schema、集合迁移／强 ETag 对照 |
| `RM-G3` | 激活证据与恢复门禁（RS5/RS6） | `GATE_PENDING` | 四类证据 Schema、必需入口覆盖规则、阻断修订绑定与解除顺序 |
| `RM-G4` | 机器稿与字段规格（RS7） | `GATE_PENDING` | 9 项机器稿、43 项索引逐项字段／错误／失败响应、增量 OpenAPI |
| `RM-G5` | 候选启用与实测（RS8） | `GATE_PENDING` | 真实入口证据、多实例确认、旧代次拒绝与同条件复测 |
| `RDB-G1`–`G3` | 空库初始化、最小写角色与竞态回归门禁 | `GATE_PENDING` | DBA、发布域、数据责任人：`RDB-Q4` 后独立空库单事务执行记录 |
| `R-S1` | 未改不写与只处理变更项 | `GATE_PENDING` | 资源目录、发布域：零编辑写请求与单侧写入轨迹 |
| `R-S2` | 封存未知不进入预览 | `GATE_PENDING` | 资源目录、发布域：原命令查证与 69／70 零调用证据 |
| `R-S3` | 只读不可变目标零写入但需实际读回 | `GATE_PENDING` | 发布域、目标侧：目标调用轨迹与锁定引用一致的读回 |

## 5. 台账规则

1. 每行状态只能取 `默认关闭` 或 `GATE_PENDING`；出现「已启用／已签认／已冻结／已放行／已通过」即为提级，断言测试失败。
2. 候选开关不进 `production` 装配、不注册路由、不生成生产客户端；`internal/resource-catalog/gate_pending_test.go` 对本文档与现有 `Handler()` 做静态断言。
3. 装配通过、静态校验、隔离测试与 `openspec validate --strict` 不解除以上条目；归档 ≠ 解除 ≠ 启用，6 个增量规格不并入 `openspec/specs/`。
