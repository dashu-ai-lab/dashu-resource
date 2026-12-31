-- 大树发布与绑定库空库基线（评审稿，非冻结）：逻辑库 resource-release / 库名与 Schema cp_delivery。
-- 文件名统一为 schema.sql；代码目录按库名 cp_delivery/ 隔离，即 ./database/{库名}/schema.sql；按 2026-12-29 最终裁决，代码仓 ./database/{库名}/schema.sql 为库表唯一交付位置。
-- 依据：大树总体技术方案 V3.5 §11、大树资源管理服务技术方案-正式版-V1.0 §2/§3/§4.1/§4.4/§4.5/§5、大树资源管理服务 API 接口详细设计-正式版-V1.0 §1–§6、数据库设计规范 V1.1，以及 openspec/changes/archive/2026-12-29-dashu-resource-db/design.md 的 5 组 9 张目标表裁决（本库 5 张）。
-- 2026-12-29 最终裁决：各模块代码仓 ./database/{库名}/schema.sql 为唯一现行口径、不再变更；统一 database/ 根 <库名>.sql 正式入口、13 份基线名、check_layout.py 登记与跨仓改造清单一并废弃，规范 §1／§5、方案 §5 的旧表述待责任域同步。
-- 本文件标「评审稿，非冻结」；空库初始化待 RDB-Q4／RDB-G1 后由 DBA 在独立空库以单事务执行同一份 schema.sql，不按环境复制或改写 DDL、不设评审索引、不恢复统一 database/ 根、不改 SERVICES/grants/ 登记、不代表结构冻结或责任域联签。
-- 所有环境共用同一套结构口径，不按环境复制、派生或改写 DDL，不设 candidate/、_review/、评审索引或第二份基线 SQL；环境差异只在连接、账号、凭据与 grants/ 授权配置。
-- 只含首版发布库 5 张表（delivery_binding、binding_version、publication_operation、publication_target_receipt、binding_block）；入口探测/运行证据与恢复记录、评测四类事实、负责人集合共 7 张候选默认关闭，不进入基线。
-- 本文件内全部对象限于 cp_delivery 单库 Schema；目录治理事实另库 cp_catalog，无跨库外键、JOIN、共享写账号或分布式事务，域外只存稳定引用。
-- 方案 §5「发布库空库门禁（待实现）」：正式写路径锁定同一绑定门禁记录、同事务比较预期代次与阻断修订并校验完整且未过期证据后提交指针与激活事实；本评审稿只提供结构，不宣称现有正式入口已具备最小写权限或竞态回归。
-- 每个逻辑库独立执行；角色授权由 grants/ 按需配置。仅用于全新空库，不执行历史迁移、不回填、不启用候选。RDB-G1–RDB-G3 仍为 GATE_PENDING。

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

CREATE SCHEMA cp_delivery;

SET default_tablespace = '';
SET default_table_access_method = heap;

-- C · 绑定门禁记录与不可变绑定版本 -------------------------------------------

CREATE TABLE cp_delivery.delivery_binding (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出，不接受请求体自报。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 绑定稳定标识，每绑定唯一门禁记录；取值：原生 uuid，必填，正式写路径锁定本行，不按接口另建门禁表。
    binding_id uuid NOT NULL,
    -- 目标引擎或运行面，与泳道构成业务唯一键；取值：非空文本（如 HARNESS／WORKFLOW），必填，具体枚举由发布契约校验，错泳道不回退默认目标。
    engine text NOT NULL,
    -- 环境内泳道键，区分候选隔离与普通流量；取值：最多 256 字符，必填，候选隔离只使用授权测试身份。
    lane_key varchar(256) NOT NULL,
    -- 目录域资源稳定引用，不是跨库外键；取值：原生 uuid，必填，由资源目录权威 API 在线校验。
    resource_id uuid NOT NULL,
    -- 当前发布代次，用于校验并发变化与预期代次；取值：正整数，默认 1，必填，紧急阻断原子推进，旧代次不得激活。
    publication_generation bigint DEFAULT 1 NOT NULL,
    -- 当前阻断修订，与发布代次分工不互换；取值：非负整数，默认 0，必填，恢复须匹配当前值。
    block_revision bigint DEFAULT 0 NOT NULL,
    -- 当前生效指针：确切资源版本稳定引用；取值：原生 uuid，可空，与绑定版本指针、生效摘要必须同时为空或同时非空。
    active_resource_version_id uuid,
    -- 当前生效指针：确切绑定版本稳定引用；取值：原生 uuid，可空，与资源版本指针、生效摘要必须同时为空或同时非空。
    active_binding_version_id uuid,
    -- 当前生效摘要，用于技术漂移与读回核对；取值：sha256: 加 64 位小写十六进制，共 71 字符，可空，格式由发布契约共同校验。
    active_digest varchar(71),
    -- 绑定状态，停用不删除历史生效记录；取值：非空文本，必填，枚举与迁移由发布契约按当前状态、代次和阻断修订裁决。
    state text NOT NULL,
    -- 绑定强 ETag 修订，用于停用与治理条件写；取值：正整数，默认 1，必填，陈旧修订按 412001 拒绝。
    binding_revision bigint DEFAULT 1 NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_delivery_binding PRIMARY KEY (environment_ref, tenant_id, binding_id),
    CONSTRAINT uk_delivery_binding_scope UNIQUE (environment_ref, tenant_id, engine, lane_key),
    CONSTRAINT ck_delivery_binding_engine CHECK (engine <> ''),
    CONSTRAINT ck_delivery_binding_lane CHECK (lane_key <> ''),
    CONSTRAINT ck_delivery_binding_state CHECK (state <> ''),
    CONSTRAINT ck_delivery_binding_generation CHECK (publication_generation >= 1),
    CONSTRAINT ck_delivery_binding_block_revision CHECK (block_revision >= 0),
    CONSTRAINT ck_delivery_binding_binding_revision CHECK (binding_revision >= 1),
    CONSTRAINT ck_delivery_binding_pointer_pair CHECK (
        (active_resource_version_id IS NULL) = (active_binding_version_id IS NULL)
        AND (active_resource_version_id IS NULL) = (active_digest IS NULL)
    ),
    CONSTRAINT ck_delivery_binding_active_digest CHECK (active_digest IS NULL OR active_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_delivery_binding_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_delivery.delivery_binding IS '发布域每绑定唯一门禁记录：当前发布代次、阻断修订与生效指针；指针只在预期代次、阻断修订及完整且未过期证据齐备时条件提交，技术回执不隐式切指针';

CREATE INDEX idx_delivery_binding_scope_updated
    ON cp_delivery.delivery_binding (environment_ref, tenant_id, updated_at, binding_id);

CREATE TABLE cp_delivery.binding_version (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 绑定版本稳定标识，标识目标配置修订而非内容版本；取值：原生 uuid，必填，封存后不可原地覆盖。
    binding_version_id uuid NOT NULL,
    -- 所属绑定稳定引用；取值：原生 uuid，必填，与作用域构成组合外键。
    binding_id uuid NOT NULL,
    -- 绑定内版本序号，用于稳定排序；取值：正整数，必填，只改目标时在原绑定下维护配置版本。
    version_no bigint NOT NULL,
    -- 绑定版本状态，只读预览不建审批、不发布；取值：DRAFT 或 SEALED，必填，首次送审校验原预览并封存适用草稿。
    state text NOT NULL,
    -- 目标配置稳定引用，不是 Nacos/Higress 配置正文；取值：最多 512 字符，可空，SEALED 必填，由发布契约校验格式。
    config_ref varchar(512),
    -- 目标集合快照，边界清晰且有版本与大小限制的结构化扩展；取值：jsonb 对象或 NULL，最多 65536 字节，不藏业务唯一键或凭据。
    targets jsonb,
    -- 确切资源版本稳定引用，目录域为权威；取值：原生 uuid，可空，SEALED 必填，不按当前最新版本推断。
    resource_version_id uuid,
    -- 适用评测证据稳定引用；取值：最多 512 字符，可空，PASS 不等于批准，错版本或过期证据不满足门禁。
    evidence_ref varchar(512),
    -- 精确输入摘要，与预览摘要、预期代次共同约束提交；取值：sha256: 加 64 位小写十六进制，共 71 字符，SEALED 必填。
    input_digest varchar(71),
    -- 只读预览摘要，不替代强 If-Match；取值：sha256: 加 64 位小写十六进制，共 71 字符，SEALED 必填。
    preview_digest varchar(71),
    -- 送审时预期发布代次，不替代阻断修订；取值：正整数，必填，旧代次提交由业务契约拒绝。
    expected_generation bigint NOT NULL,
    -- 绑定版本修订，强 ETag 由本值与作用域映射；取值：正整数，默认 1，必填，陈旧修订按 412001 拒绝。
    binding_revision bigint DEFAULT 1 NOT NULL,
    -- 封存时点，接口统一 UTC；取值：timestamptz，可空，仅 SEALED 非空，不以伪造日期代替未知。
    sealed_at timestamptz,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，封存后不得随版本内容变更。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_binding_version PRIMARY KEY (environment_ref, tenant_id, binding_version_id),
    CONSTRAINT uk_binding_version_scope_id UNIQUE (environment_ref, tenant_id, binding_id, binding_version_id),
    CONSTRAINT uk_binding_version_scope_no UNIQUE (environment_ref, tenant_id, binding_id, version_no),
    CONSTRAINT fk_binding_version_binding FOREIGN KEY (environment_ref, tenant_id, binding_id)
        REFERENCES cp_delivery.delivery_binding (environment_ref, tenant_id, binding_id),
    CONSTRAINT ck_binding_version_state CHECK (state IN ('DRAFT', 'SEALED')),
    CONSTRAINT ck_binding_version_sealed CHECK (
        (state = 'SEALED' AND sealed_at IS NOT NULL AND config_ref IS NOT NULL
            AND resource_version_id IS NOT NULL AND input_digest IS NOT NULL AND preview_digest IS NOT NULL)
        OR (state = 'DRAFT' AND sealed_at IS NULL)
    ),
    CONSTRAINT ck_binding_version_input_digest CHECK (input_digest IS NULL OR input_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_binding_version_preview_digest CHECK (preview_digest IS NULL OR preview_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_binding_version_config_ref CHECK (config_ref IS NULL OR config_ref <> ''),
    CONSTRAINT ck_binding_version_targets CHECK (targets IS NULL OR jsonb_typeof(targets) = 'object'),
    CONSTRAINT ck_binding_version_targets_size CHECK (targets IS NULL OR octet_length(targets::text) <= 65536),
    CONSTRAINT ck_binding_version_no CHECK (version_no >= 1),
    CONSTRAINT ck_binding_version_generation CHECK (expected_generation >= 1),
    CONSTRAINT ck_binding_version_revision CHECK (binding_revision >= 1),
    CONSTRAINT ck_binding_version_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_delivery.binding_version IS '不可变绑定版本：目标配置修订、确切资源版本与证据引用、输入／预览摘要与预期代次；只读预览不建审批，封存后不原地覆盖';

CREATE INDEX idx_binding_version_binding_state
    ON cp_delivery.binding_version (environment_ref, tenant_id, binding_id, state, version_no);

-- D · 发布操作与逐目标回执 ---------------------------------------------------

CREATE TABLE cp_delivery.publication_operation (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 发布域自有操作标识，与目录域受理事实不共用；取值：原生 uuid，必填，断线后按原 operation_id 查证。
    operation_id uuid NOT NULL,
    -- 所属绑定稳定引用；取值：原生 uuid，必填，与作用域构成组合外键。
    binding_id uuid NOT NULL,
    -- 发布动作，决定目标与证据门槛；取值：非空文本（如 PUBLISH／ROLLBACK），必填，具体枚举由发布契约校验。
    action text NOT NULL,
    -- 确切资源版本稳定引用；取值：原生 uuid，必填，发布操作关联确切版本，不读当前最新版本。
    resource_version_id uuid NOT NULL,
    -- 确切绑定版本稳定引用；取值：原生 uuid，必填，与资源版本共同绑定计划摘要。
    binding_version_id uuid NOT NULL,
    -- 原审批关联稳定引用，审批域为权威；取值：最多 512 字符，可空，批准绑定到唯一原操作，不存审批副本。
    approval_ref varchar(512),
    -- 精确输入摘要，不重做预览；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    input_digest varchar(71) NOT NULL,
    -- 原预览摘要，用于批准消费复核；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    preview_digest varchar(71) NOT NULL,
    -- 预期发布代次，与阻断修订分工不互换；取值：正整数，必填，旧代次不得提交激活事实。
    expected_generation bigint NOT NULL,
    -- 操作状态，消费未知或执行后果未知不得宣告成功；取值：AUTHORIZING／QUEUED／APPLYING／VERIFYING／RECONCILING／SUCCEEDED／FAILED（控制面 API 协议 V1.0.10 §3.6 的 7 状态），必填，迁移由当前状态与执行代次作写入条件。
    status text NOT NULL,
    -- 执行代次，后台领取时条件递增；取值：非负整数，默认 0，必填，旧执行者不得提交回执或切指针。
    execution_epoch bigint DEFAULT 0 NOT NULL,
    -- 当前持租实例稳定引用；取值：最多 256 字符，可空，与租约截止必须成对出现或同时为空。
    lease_owner_ref varchar(256),
    -- 当前租约截止时点；取值：UTC timestamptz，可空，与持租实例必须成对出现或同时为空。
    lease_until timestamptz,
    -- 可信服务调用方稳定引用，与动作、原键构成幂等键域；取值：最多 256 字符，必填。
    caller_ref varchar(256) NOT NULL,
    -- 原幂等键，未知 ID 且确认仍在窗口内才以完全相同请求和键重放；取值：最多 256 字符，必填，不换键重发。
    idempotency_key varchar(256) NOT NULL,
    -- 规范化请求摘要，绑定路径、目标、输入、版本与代次条件；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    request_digest varchar(71) NOT NULL,
    -- 原 HTTP 状态，202 只表示持久受理；取值：100–599 的整数，必填，临时 504 不缓存为永久幂等结果。
    http_status integer NOT NULL,
    -- 脱敏审计意图稳定引用，审计结果仍归审计域；取值：最多 512 字符，可空，不存审批或审计全文。
    audit_intent_ref varchar(512),
    -- 技术追踪稳定引用；取值：最多 512 字符，可空，不含凭据或上游原始报文。
    trace_ref varchar(512),
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_publication_operation PRIMARY KEY (environment_ref, tenant_id, operation_id),
    CONSTRAINT uk_publication_operation_idempotency UNIQUE (environment_ref, tenant_id, caller_ref, action, idempotency_key),
    CONSTRAINT fk_publication_operation_binding FOREIGN KEY (environment_ref, tenant_id, binding_id)
        REFERENCES cp_delivery.delivery_binding (environment_ref, tenant_id, binding_id),
    CONSTRAINT ck_publication_operation_action CHECK (action <> ''),
    CONSTRAINT ck_publication_operation_status CHECK (status IN ('AUTHORIZING', 'QUEUED', 'APPLYING', 'VERIFYING', 'RECONCILING', 'SUCCEEDED', 'FAILED')),
    CONSTRAINT ck_publication_operation_caller CHECK (caller_ref <> ''),
    CONSTRAINT ck_publication_operation_key CHECK (idempotency_key <> ''),
    CONSTRAINT ck_publication_operation_input_digest CHECK (input_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_publication_operation_preview_digest CHECK (preview_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_publication_operation_request_digest CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_publication_operation_generation CHECK (expected_generation >= 1),
    CONSTRAINT ck_publication_operation_epoch CHECK (execution_epoch >= 0),
    CONSTRAINT ck_publication_operation_lease_pair CHECK ((lease_owner_ref IS NULL) = (lease_until IS NULL)),
    CONSTRAINT ck_publication_operation_http_status CHECK (http_status BETWEEN 100 AND 599),
    CONSTRAINT ck_publication_operation_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_delivery.publication_operation IS '发布域原操作：批准绑定、确切版本与预期代次、持久受理与执行代次、幂等回执；202 不是生效，技术回执或状态更新不得隐式切指针';

CREATE UNIQUE INDEX uk_publication_operation_pending_binding
    ON cp_delivery.publication_operation (environment_ref, tenant_id, binding_id)
    WHERE status IN ('AUTHORIZING', 'QUEUED', 'APPLYING', 'VERIFYING', 'RECONCILING');

CREATE INDEX idx_publication_operation_scope_created
    ON cp_delivery.publication_operation (environment_ref, tenant_id, created_at, operation_id);

CREATE INDEX idx_publication_operation_status
    ON cp_delivery.publication_operation (environment_ref, tenant_id, status, updated_at, operation_id);

CREATE TABLE cp_delivery.publication_target_receipt (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 原发布操作稳定引用；取值：原生 uuid，必填，与作用域构成组合外键，迟到回执只用于原操作取证。
    operation_id uuid NOT NULL,
    -- 稳定目标键，由原操作、目标与动作确定；取值：最多 256 字符，必填，不换键重发、按原目标键读回一致才补记。
    target_key varchar(256) NOT NULL,
    -- 目标模式，决定是否需要写回执与实际读回；取值：READ（只读目标）或 WRITE（写入型目标），必填，只读目标零写入且必须有实际读回。
    target_mode text NOT NULL,
    -- 期望摘要，下游调用前随目标意图持久写入；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    expected_digest varchar(71) NOT NULL,
    -- 实际读回摘要，错版或未知均阻止激活且不得记为「不涉及」；取值：sha256: 加 64 位小写十六进制，共 71 字符，可空，由发布契约校验何时必填。
    actual_digest varchar(71),
    -- 写回执稳定引用，仅写入型目标保存；取值：最多 512 字符，可空，目标写回执与实际读回分别保留。
    write_receipt_ref varchar(512),
    -- 规范化物理目标写权稳定引用；取值：最多 512 字符，可空，写入型目标必填，写入结果未知不转让写权。
    write_authority_ref varchar(512),
    -- 远端审计接纳回执稳定引用；取值：最多 512 字符，可空，写入型目标必填，任一未确认不执行对应动作。
    audit_acceptance_ref varchar(512),
    -- 回执状态，分目标分别留证；取值：非空文本，必填，枚举与迁移由发布契约按原操作与代次裁决。
    status text NOT NULL,
    -- 观测时点，接口统一 UTC；取值：timestamptz，可空，不以伪造日期代替未知。
    observed_at timestamptz,
    -- 记录时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_publication_target_receipt PRIMARY KEY (environment_ref, tenant_id, operation_id, target_key),
    CONSTRAINT fk_publication_target_receipt_operation FOREIGN KEY (environment_ref, tenant_id, operation_id)
        REFERENCES cp_delivery.publication_operation (environment_ref, tenant_id, operation_id),
    CONSTRAINT ck_publication_target_receipt_mode CHECK (target_mode IN ('READ', 'WRITE')),
    CONSTRAINT ck_publication_target_receipt_key CHECK (target_key <> ''),
    CONSTRAINT ck_publication_target_receipt_status CHECK (status <> ''),
    CONSTRAINT ck_publication_target_receipt_expected_digest CHECK (expected_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_publication_target_receipt_actual_digest CHECK (actual_digest IS NULL OR actual_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_publication_target_receipt_read_no_write CHECK (target_mode <> 'READ' OR write_receipt_ref IS NULL),
    CONSTRAINT ck_publication_target_receipt_write_intent CHECK (target_mode <> 'WRITE' OR (write_authority_ref IS NOT NULL AND audit_acceptance_ref IS NOT NULL)),
    CONSTRAINT ck_publication_target_receipt_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_delivery.publication_target_receipt IS '逐目标副作用意图与回执：期望摘要与实际读回、仅写入型目标的写回执与写权、远端审计接纳回执；分目标留证，未知不换键补发';

CREATE INDEX idx_publication_target_receipt_status
    ON cp_delivery.publication_target_receipt (environment_ref, tenant_id, status, recorded_at, operation_id);

-- E · 独立阻断事实 -----------------------------------------------------------

CREATE TABLE cp_delivery.binding_block (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 阻断稳定标识，每项独立记录；取值：原生 uuid，必填，解除一项不覆盖其他拒绝。
    block_id uuid NOT NULL,
    -- 所属绑定稳定引用；取值：原生 uuid，必填，与作用域构成组合外键，紧急阻断不排发布队列。
    binding_id uuid NOT NULL,
    -- 阻断原因；取值：非空文本，必填，不含凭据或上游原始报文。
    reason text NOT NULL,
    -- 登记时发布代次，与阻断修订同事务原子推进；取值：正整数，必填。
    publication_generation bigint NOT NULL,
    -- 登记时阻断修订，恢复须匹配当前值；取值：正整数，必填，旧修订不得激活或解除阻断。
    block_revision bigint NOT NULL,
    -- 逐入口确认状态，200 只证明权威已登记；取值：非空文本（如 PENDING_CONFIRMATION／CONFIRMED），必填，具体枚举由发布契约冻结，未确认不得宣称已闭环。
    enforcement_status text NOT NULL,
    -- 受阻范围，边界清晰且有版本与大小限制的结构化扩展；取值：jsonb 对象或 NULL，最多 65536 字节，不藏授权字段或凭据。
    blocked_scope jsonb,
    -- 逐入口确认证据稳定引用；取值：最多 512 字符，可空，全部适用入口实际拒绝须逐入口取证。
    enforcement_evidence_ref varchar(512),
    -- 可信服务调用方稳定引用，与原键构成幂等键域；取值：最多 256 字符，必填。
    caller_ref varchar(256) NOT NULL,
    -- 原幂等键，未知结果按原键查证；取值：最多 256 字符，必填，不重放停用。
    idempotency_key varchar(256) NOT NULL,
    -- 解除时点，接口统一 UTC；取值：timestamptz，可空，仅在门禁确认及证据齐备后写入，企业封禁／员工撤权由原权威解除。
    cleared_at timestamptz,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点，列的默认值不负责更新；取值：timestamptz，默认当前时点，必填，由写入方随逐入口确认或解除状态的有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_binding_block PRIMARY KEY (environment_ref, tenant_id, block_id),
    CONSTRAINT uk_binding_block_idempotency UNIQUE (environment_ref, tenant_id, caller_ref, idempotency_key),
    CONSTRAINT fk_binding_block_binding FOREIGN KEY (environment_ref, tenant_id, binding_id)
        REFERENCES cp_delivery.delivery_binding (environment_ref, tenant_id, binding_id),
    CONSTRAINT ck_binding_block_reason CHECK (reason <> ''),
    CONSTRAINT ck_binding_block_enforcement_status CHECK (enforcement_status <> ''),
    CONSTRAINT ck_binding_block_caller CHECK (caller_ref <> ''),
    CONSTRAINT ck_binding_block_key CHECK (idempotency_key <> ''),
    CONSTRAINT ck_binding_block_generation CHECK (publication_generation >= 1),
    CONSTRAINT ck_binding_block_revision CHECK (block_revision >= 1),
    CONSTRAINT ck_binding_block_scope_shape CHECK (blocked_scope IS NULL OR jsonb_typeof(blocked_scope) = 'object'),
    CONSTRAINT ck_binding_block_scope_size CHECK (blocked_scope IS NULL OR octet_length(blocked_scope::text) <= 65536),
    CONSTRAINT ck_binding_block_cleared CHECK (cleared_at IS NULL OR enforcement_evidence_ref IS NOT NULL),
    CONSTRAINT ck_binding_block_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_delivery.binding_block IS '发布域独立阻断事实：每项独立登记并原子推进代次与阻断修订，200 只证明权威已登记；逐入口确认、解除与恢复门禁按当前阻断修订裁决';

CREATE INDEX idx_binding_block_active
    ON cp_delivery.binding_block (environment_ref, tenant_id, binding_id, block_revision)
    WHERE cleared_at IS NULL;
