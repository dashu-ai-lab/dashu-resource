// Command resource-api 是 dashu-resource 的唯一组合根：Load → Validate → assemble。
// 单一私有监听承载资源目录、发布与评测三个逻辑模块，不注册候选入口。
package main

import (
	"fmt"
	"os"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 启动顺序固定为 Load → Validate → assemble → Serve，任一环节失败即非零退出。
// --check-config 是独立分面，只验证可信配置完整性与两库独立归属，
// 不建连、不监听、不装配演示适配器，也不能用来宣称服务已就绪。
// 拒绝启动只输出已登记码、可安全展示描述与缺失字段名，
// 不打印 DSN、CA、证书、秘密引用、令牌或原因链原文。
// 组合根改造以本变更前的提交为回滚点；带码错误收敛以
// cmd 与 internal 导入单元为回滚粒度；两份 schema.sql 以现状为基线不新增别名。
// 4 份 openapi 机器稿、正式技术方案、API 主分册、三份附件与
// 02–07 约束规范正文均不改写；openspec/specs/ 主规格不并入增量规格。
// 候选开关、GATE_PENDING 台账与四级证据分级由 docs/ 台账持有，
// 启动成功只证明可装配，不登记权限动作、不启用候选、不签发放行证据。
// 缺真实组件夹具、go1.24.0 同条件复测、arm64 原生复测与责任域联签，
// 一律按 fixture-blockers.md 单列阻塞，静态校验与隔离测试不提级证据。
// 归档 ≠ 解除 ≠ 启用：RS1–RS8、RM-G1–G5、RDB-G1–G3 与 R-S1–R-S3
// 仍由责任域给出首份交付物，本命令不代签、不勾选销项。

// 核对配置Flag，固定取值，口径以正式文档为准
const checkConfigFlag = "--check-config"

// report 只打印已登记码、可安全展示描述与缺失字段名称，不打印 DSN、秘密或原因链。
func report(err error, cfg Config) {
	fmt.Fprintln(os.Stderr, specconst.Describe(specconst.CodeOf(err)))
	for _, field := range cfg.MissingFields() {
		fmt.Fprintf(os.Stderr, "缺少或冲突的配置项: %s\n", field)
	}
}

func main() {
	// --check-config 是独立分面，只做可信配置校验，不建连、不监听、不装配演示适配器。
	cfg := loadFromEnv()
	if len(os.Args) > 1 && os.Args[1] == checkConfigFlag {
		if err := cfg.Validate(); err != nil {
			report(err, cfg)
			os.Exit(1)
		}
		fmt.Println("resource-api configuration validated")
		return
	}
	host, err := assemble(cfg)
	if err != nil {
		report(err, cfg)
		os.Exit(1)
	}
	// 装配通过只证明可启动，不代表契约冻结、候选启用或生产放行。
	if err := host.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, specconst.Describe(specconst.CodeOf(err)))
		os.Exit(1)
	}
}
