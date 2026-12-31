-- 大树资源目录库空库基线（评审稿，非冻结）：逻辑库 resource-catalog / 库名与 Schema cp_catalog。
-- 文件名统一为 schema.sql；代码目录按库名 cp_catalog/ 隔离，即 ./database/{库名}/schema.sql；按 2026-12-29 最终裁决，代码仓 ./database/{库名}/schema.sql 为库表唯一交付位置。
-- 依据：大树总体技术方案 V3.5 §11、大树资源管理服务技术方案-正式版-V1.0 §2/§3/§3.1/§4.1/§5、大树资源管理服务 API 接口详细设计-正式版-V1.0 §1–§5、数据库设计规范 V1.1，以及 openspec/changes/archive/2026-12-29-dashu-resource-db/design.md 的 5 组 9 张目标表裁决（本库 4 张）。
-- 2026-12-29 最终裁决：各模块代码仓 ./database/{库名}/schema.sql 为唯一现行口径、不再变更；统一 database/ 根 <库名>.sql 正式入口、13 份基线名、check_layout.py 登记与跨仓改造清单一并废弃，规范 §1／§5、方案 §5 的旧表述待责任域同步。
-- 本文件标「评审稿，非冻结」；空库初始化待 RDB-Q4／RDB-G1 后由 DBA 在独立空库以单事务执行同一份 schema.sql，不按环境复制或改写 DDL、不设评审索引、不恢复统一 database/ 根、不改 SERVICES/grants/ 登记、不代表结构冻结或责任域联签。
-- 所有环境共用同一套结构口径，不按环境复制、派生或改写 DDL，不设 candidate/、_review/、评审索引或第二份基线 SQL；环境差异只在连接、账号、凭据与 grants/ 授权配置。
-- 只含首版目录库 4 张表（resource、resource_version、resource_relation、catalog_operation）；负责人集合、评测四类事实、入口探测/运行证据与恢复记录共 7 张候选默认关闭，不进入基线。
-- 本文件内全部对象限于 cp_catalog 单库 Schema；发布事实另库 cp_delivery，无跨库外键、JOIN、共享写账号或分布式事务，域外只存稳定引用。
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

CREATE SCHEMA cp_catalog;

SET default_tablespace = '';
SET default_table_access_method = heap;

-- A · 资源与责任归属 ---------------------------------------------------------

CREATE TABLE cp_catalog.resource (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出，不接受请求体自报。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出，不接受请求体自报。
    tenant_id varchar(160) NOT NULL,
    -- 资源稳定标识，登记时由服务端生成；取值：原生 uuid，必填，重放返回原值不登记别名。
    resource_id uuid NOT NULL,
    -- 资源类型，决定清单校验与适用发布目标；取值：非空文本（如 MCP／SKILL／CODE／SERVICE），必填，具体枚举由资源目录契约校验，不以空串代替未知。
    kind text NOT NULL,
    -- 资源业务键，与类型构成作用域内唯一键；取值：最多 256 字符，必填，不同键撞同一资源由业务契约拒绝。
    resource_key varchar(256) NOT NULL,
    -- 资源展示名称；取值：最多 256 字符，必填，不是业务唯一键。
    name varchar(256) NOT NULL,
    -- 单值负责人稳定引用，保留原契约不改义不扩型；取值：最多 256 字符，必填，负责人是否仍有办理资格由权限权威按当前关系核验。
    owner_ref varchar(256) NOT NULL,
    -- 风险级别，用于审批与发布门禁分档；取值：非空文本，必填，档位与含义由资源目录契约校验。
    risk_level text NOT NULL,
    -- 资源状态，停用或封禁不删除历史生效记录；取值：非空文本，必填，状态迁移由当前状态与治理修订作写入条件，枚举由资源目录契约校验。
    state text NOT NULL,
    -- 治理修订，负责人集合与治理元数据的并发前置条件；取值：正整数，默认 1，必填，陈旧修订按 412001 拒绝并读回确认。
    governance_revision bigint DEFAULT 1 NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点，列的默认值不负责更新；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_resource PRIMARY KEY (environment_ref, tenant_id, resource_id),
    CONSTRAINT uk_resource_scope_key UNIQUE (environment_ref, tenant_id, kind, resource_key),
    CONSTRAINT ck_resource_kind CHECK (kind <> ''),
    CONSTRAINT ck_resource_key CHECK (resource_key <> ''),
    CONSTRAINT ck_resource_name CHECK (name <> ''),
    CONSTRAINT ck_resource_owner CHECK (owner_ref <> ''),
    CONSTRAINT ck_resource_risk_level CHECK (risk_level <> ''),
    CONSTRAINT ck_resource_state CHECK (state <> ''),
    CONSTRAINT ck_resource_governance_revision CHECK (governance_revision >= 1),
    CONSTRAINT ck_resource_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_catalog.resource IS '资源域拥有的资源标识、责任归属与治理修订；登记原子创建资源、初稿及回执，负责人集合另记候选，不授予资源使用或审批权限';

CREATE INDEX idx_resource_scope_updated
    ON cp_catalog.resource (environment_ref, tenant_id, updated_at, resource_id);

CREATE INDEX idx_resource_owner
    ON cp_catalog.resource (environment_ref, tenant_id, owner_ref);

-- B · 封存治理版本、关系与本域回执 -------------------------------------------

CREATE TABLE cp_catalog.resource_version (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 版本稳定标识，标识内容而非当前可见项；取值：原生 uuid，必填，不被 active_version_id 或 latest 语义替代。
    version_id uuid NOT NULL,
    -- 所属资源稳定引用；取值：原生 uuid，必填，与作用域构成组合外键。
    resource_id uuid NOT NULL,
    -- 资源内版本序号，用于稳定排序；取值：正整数，必填，封存后不可原地覆盖内容。
    version_no bigint NOT NULL,
    -- 版本状态，草稿按强 ETag 并发控制；取值：DRAFT 或 SEALED，必填，陈旧修订重读确认、已封存不重封。
    state text NOT NULL,
    -- 清单与配置稳定引用，不是资产原文或原生定义；取值：最多 512 字符，可空，SEALED 必填，由资源目录契约校验格式。
    manifest_ref varchar(512),
    -- 核准技术引用，指向 Nacos/Higress 等受管配置而非配置正文；取值：最多 512 字符，可空，密钥只存引用。
    technical_ref varchar(512),
    -- 核准工具范围，边界清晰且有版本与大小限制的结构化扩展；取值：jsonb 对象或 NULL，最多 65536 字节，不藏业务唯一键、授权字段或凭据。
    tool_scope jsonb,
    -- 清单摘要，与依赖摘要构成双摘要且不可互代；取值：sha256: 加 64 位小写十六进制，共 71 字符，SEALED 必填。
    manifest_digest varchar(71),
    -- 精确依赖摘要，封存时核对；取值：sha256: 加 64 位小写十六进制，共 71 字符，SEALED 必填。
    dependency_digest varchar(71),
    -- 精确依赖锁定（版本与摘要）的结构化扩展；取值：jsonb 对象或 NULL，最多 65536 字节，由封存契约校验内容，不存依赖正文。
    dependency_spec jsonb,
    -- 版本修订，强 ETag 由本值与作用域映射；取值：正整数，默认 1，必填，陈旧修订按 412001 拒绝。
    version_revision bigint DEFAULT 1 NOT NULL,
    -- 封存时点，接口统一 UTC；取值：timestamptz，可空，仅 SEALED 非空，不以伪造日期代替未知。
    sealed_at timestamptz,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，封存后不得随版本内容变更。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_resource_version PRIMARY KEY (environment_ref, tenant_id, version_id),
    CONSTRAINT uk_resource_version_scope_no UNIQUE (environment_ref, tenant_id, resource_id, version_no),
    CONSTRAINT fk_resource_version_resource FOREIGN KEY (environment_ref, tenant_id, resource_id)
        REFERENCES cp_catalog.resource (environment_ref, tenant_id, resource_id),
    CONSTRAINT ck_resource_version_state CHECK (state IN ('DRAFT', 'SEALED')),
    CONSTRAINT ck_resource_version_sealed CHECK (
        (state = 'SEALED' AND sealed_at IS NOT NULL AND manifest_ref IS NOT NULL
            AND manifest_digest IS NOT NULL AND dependency_digest IS NOT NULL)
        OR (state = 'DRAFT' AND sealed_at IS NULL)
    ),
    CONSTRAINT ck_resource_version_manifest_digest CHECK (manifest_digest IS NULL OR manifest_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_resource_version_dependency_digest CHECK (dependency_digest IS NULL OR dependency_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_resource_version_manifest_ref CHECK (manifest_ref IS NULL OR manifest_ref <> ''),
    CONSTRAINT ck_resource_version_tool_scope CHECK (tool_scope IS NULL OR jsonb_typeof(tool_scope) = 'object'),
    CONSTRAINT ck_resource_version_tool_scope_size CHECK (tool_scope IS NULL OR octet_length(tool_scope::text) <= 65536),
    CONSTRAINT ck_resource_version_dependency_spec CHECK (dependency_spec IS NULL OR jsonb_typeof(dependency_spec) = 'object'),
    CONSTRAINT ck_resource_version_dependency_spec_size CHECK (dependency_spec IS NULL OR octet_length(dependency_spec::text) <= 65536),
    CONSTRAINT ck_resource_version_no CHECK (version_no >= 1),
    CONSTRAINT ck_resource_version_revision CHECK (version_revision >= 1),
    CONSTRAINT ck_resource_version_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_catalog.resource_version IS '封存治理版本：确切版本与双摘要、精确依赖锁定、草稿强 ETag 条件写；封存后不可覆盖，不存制品字节、模型密钥或工作流定义正文';

CREATE INDEX idx_resource_version_resource_state
    ON cp_catalog.resource_version (environment_ref, tenant_id, resource_id, state, version_no);

CREATE TABLE cp_catalog.resource_relation (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 关系稳定标识；取值：原生 uuid，必填，一次登记一行，不按接口或投影拆表。
    relation_id uuid NOT NULL,
    -- 关系类型，CODE 与 SERVICE 分别登记再由关系关联；取值：非空文本，必填，具体枚举由资源目录契约校验。
    relation_type text NOT NULL,
    -- 双向登记的方向标记；取值：OUTBOUND 或 INBOUND，必填，不因方向重复授予资源使用或审批权限。
    direction text NOT NULL,
    -- 源确切版本稳定引用；取值：原生 uuid，必填，与作用域构成组合外键，不接受草稿或最新版本推断。
    source_version_id uuid NOT NULL,
    -- 目标确切版本稳定引用；取值：原生 uuid，必填，与作用域构成组合外键，跨租户或跨库引用由组合外键拒绝。
    target_version_id uuid NOT NULL,
    -- 目标版本摘要，用于精确依赖读回；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    target_digest varchar(71) NOT NULL,
    -- 关系登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_resource_relation PRIMARY KEY (environment_ref, tenant_id, relation_id),
    CONSTRAINT uk_resource_relation_scope UNIQUE (environment_ref, tenant_id, relation_type, direction, source_version_id, target_version_id),
    CONSTRAINT fk_resource_relation_source FOREIGN KEY (environment_ref, tenant_id, source_version_id)
        REFERENCES cp_catalog.resource_version (environment_ref, tenant_id, version_id),
    CONSTRAINT fk_resource_relation_target FOREIGN KEY (environment_ref, tenant_id, target_version_id)
        REFERENCES cp_catalog.resource_version (environment_ref, tenant_id, version_id),
    CONSTRAINT ck_resource_relation_direction CHECK (direction IN ('OUTBOUND', 'INBOUND')),
    CONSTRAINT ck_resource_relation_type CHECK (relation_type <> ''),
    CONSTRAINT ck_resource_relation_distinct CHECK (source_version_id <> target_version_id),
    CONSTRAINT ck_resource_relation_target_digest CHECK (target_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_resource_relation_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_catalog.resource_relation IS '双向资源关系与版本级依赖：每次登记绑定确切版本与摘要，关系本身不授予资源使用、审批或生产发布权限';

CREATE INDEX idx_resource_relation_target
    ON cp_catalog.resource_relation (environment_ref, tenant_id, target_version_id);

CREATE TABLE cp_catalog.catalog_operation (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与环境构成隔离作用域；取值：最多 160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 目录域自有操作标识；取值：原生 uuid，必填，201/200 的原回执按此查询，不伪造 ID。
    operation_id uuid NOT NULL,
    -- 命令种类，覆盖登记、编辑、封存与移交等本域持久命令；取值：非空文本，必填，具体枚举由资源目录契约校验，不按 14 项目录操作拆表。
    operation_kind text NOT NULL,
    -- 可信服务调用方稳定引用，与操作种类、原键构成幂等键域；取值：最多 256 字符，必填，不取请求体身份字段。
    caller_ref varchar(256) NOT NULL,
    -- 原幂等键，未知结果沿原键查证；取值：最多 256 字符，必填，同键同参返回原回执、异参由业务契约拒绝。
    idempotency_key varchar(256) NOT NULL,
    -- 规范化请求摘要，绑定路径、目标、输入与修订条件；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    request_digest varchar(71) NOT NULL,
    -- 关联资源稳定引用；取值：原生 uuid，可空，与作用域构成可选组合外键，不以空串代替未知。
    resource_id uuid,
    -- 关联确切版本稳定引用；取值：原生 uuid，可空，与作用域构成可选组合外键。
    version_id uuid,
    -- 原 HTTP 状态，用于重放返回同一回执；取值：100–599 的整数，必填，临时错误不缓存为永久幂等结果。
    http_status integer NOT NULL,
    -- 回执状态，表示受理而非执行终态；取值：非空文本，必填，状态迁移与枚举由资源目录契约校验。
    status text NOT NULL,
    -- 脱敏审计意图稳定引用，审计结果仍归审计域；取值：最多 512 字符，可空，不存审计全文。
    audit_intent_ref varchar(512),
    -- 技术追踪稳定引用；取值：最多 512 字符，可空，不含凭据或上游原始报文。
    trace_ref varchar(512),
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_catalog_operation PRIMARY KEY (environment_ref, tenant_id, operation_id),
    CONSTRAINT uk_catalog_operation_idempotency UNIQUE (environment_ref, tenant_id, caller_ref, operation_kind, idempotency_key),
    CONSTRAINT fk_catalog_operation_resource FOREIGN KEY (environment_ref, tenant_id, resource_id)
        REFERENCES cp_catalog.resource (environment_ref, tenant_id, resource_id),
    CONSTRAINT fk_catalog_operation_version FOREIGN KEY (environment_ref, tenant_id, version_id)
        REFERENCES cp_catalog.resource_version (environment_ref, tenant_id, version_id),
    CONSTRAINT ck_catalog_operation_kind CHECK (operation_kind <> ''),
    CONSTRAINT ck_catalog_operation_caller CHECK (caller_ref <> ''),
    CONSTRAINT ck_catalog_operation_key CHECK (idempotency_key <> ''),
    CONSTRAINT ck_catalog_operation_status CHECK (status <> ''),
    CONSTRAINT ck_catalog_operation_request_digest CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_catalog_operation_http_status CHECK (http_status BETWEEN 100 AND 599),
    CONSTRAINT ck_catalog_operation_scope_nonempty CHECK (environment_ref <> '' AND tenant_id <> '')
);

COMMENT ON TABLE cp_catalog.catalog_operation IS '目录域命令回执：幂等键域、规范化摘要、原 HTTP 状态与脱敏审计意图同事务写入；先鉴权再核对原键最后判修订，不复制审批或审计事实';

CREATE INDEX idx_catalog_operation_scope_created
    ON cp_catalog.catalog_operation (environment_ref, tenant_id, operation_kind, created_at, operation_id);

CREATE INDEX idx_catalog_operation_version
    ON cp_catalog.catalog_operation (environment_ref, tenant_id, version_id);
