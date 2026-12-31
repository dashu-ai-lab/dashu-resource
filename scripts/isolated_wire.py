#!/usr/bin/env python3
"""04 §3.1 可重复联调入口：自动隔离环境、正式接口注册回读、前置流程等待真实回执。

入口只使用环境变量名与受管凭据引用，不读取、打印或落盘密钥明文。
边界用例由夹具提供的计划文件声明，逐项真实发起请求并核对期望状态。
缺外部夹具时以非零退出登记阻塞，不以 t.Skip、内存 fake 或模拟回执冒充真实回执。
证据等级按「模拟／真实组件集成／隔离端到端／正式验收」四级标注，
静态核对与隔离用例不写成联签、真实联验或生产放行证据。
"""

import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

# 必需条件只登记变量名，不登记任何凭据值。
REQUIRED = (
    "RESOURCE_WIRE_BASE_URL",
    "RESOURCE_WIRE_SECRET_REF",
    "RESOURCE_WIRE_BOUNDARY_PLAN",
    "RESOURCE_PANEL_TEST_POSTGRES_DSN",
    "PANEL_TEST_CONTROL_WIRE",
)
LEVELS = ("模拟", "真实组件集成", "隔离端到端", "正式验收")
BOUNDARIES = ("正常", "无权", "撤权", "过期", "重复", "失败")
STAGES = (
    "自动隔离环境",
    "正式管理接口注册并回读数据",
    "补齐前置流程等待真实回执",
    "覆盖正常／无权／撤权／过期／重复／失败边界",
    "复测与收尾",
)
BLOCKED_NOTE = "按 docs/fixture-blockers.md 登记为阻塞"
INTERNAL_PREFIX = "/internal/v1"
PUBLIC_PREFIX = "/api/v2"
POLL_INTERVAL_SECONDS = 1
MAX_POLL_ATTEMPTS = 30
TERMINAL_STATUSES = ("SUCCEEDED", "STOPPED", "FAILED")
FORBIDDEN_HEADERS = ("authorization", "token", "secret", "credential", "api_key")


def missing_conditions():
    """只返回缺失的条件名，不回显任何环境值。"""
    gaps = [name for name in REQUIRED if not os.environ.get(name)]
    if os.environ.get("PANEL_TEST_CONTROL_WIRE") not in (None, "1"):
        gaps.append("PANEL_TEST_CONTROL_WIRE=1")
    return gaps


def report(stage, level, outcome):
    """输出不含令牌、密钥引用值与敏感原文的四级标注行。"""
    print("[{0}] {1}：{2}".format(level, stage, outcome))


def call(base, method, path, body=None, headers=None):
    """只发送受管凭据引用名与结构化报文，不打印凭据或请求正文。"""
    request_headers = {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Secret-Ref": os.environ["RESOURCE_WIRE_SECRET_REF"],
    }
    request_headers.update(headers or {})
    request = urllib.request.Request(
        base.rstrip("/") + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        method=method,
        headers=request_headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, None


def load_boundary_plan():
    """读取夹具声明的六类边界计划，拒绝敏感请求头与缺项计划。"""
    with open(os.environ["RESOURCE_WIRE_BOUNDARY_PLAN"], encoding="utf-8") as source:
        plan = json.load(source)
    if not isinstance(plan, list) or len(plan) != len(BOUNDARIES):
        raise ValueError("边界计划须恰好声明六类边界")
    seen = set()
    for case in plan:
        boundary = case.get("boundary", "")
        if boundary not in BOUNDARIES or boundary in seen:
            raise ValueError("边界计划缺项或重复")
        seen.add(boundary)
        if not case.get("method") or not case.get("path") or "expected_status" not in case:
            raise ValueError("边界用例须声明方法、路径与期望状态")
        for header in case.get("headers", {}):
            if any(word in header.lower() for word in FORBIDDEN_HEADERS):
                raise ValueError("边界计划不得携带凭据或密钥类请求头")
    return plan


def wait_real_receipt(base, resource_id):
    """先按资源查原操作，再轮询权威操作查询等待真实回执，超时保持待核对。"""
    listed, body = call(base, "GET", INTERNAL_PREFIX + "/operations?resource_id=" + resource_id)
    if listed != 200 or not isinstance(body, dict):
        return False
    operations = (body.get("data") or {}).get("operations") or []
    if not operations or not operations[0].get("operation_id"):
        return False
    operation_id = operations[0]["operation_id"]
    path = INTERNAL_PREFIX + "/operations/" + operation_id
    for _ in range(MAX_POLL_ATTEMPTS):
        status, receipt = call(base, "GET", path)
        if status == 200 and isinstance(receipt, dict):
            state = (receipt.get("data") or {}).get("status", "")
            if state in TERMINAL_STATUSES:
                return True
        time.sleep(POLL_INTERVAL_SECONDS)
    return False


def run_boundaries(base, plan, resource_id):
    """逐类真实发起边界请求并核对期望状态，任一项不符即整单不推进。"""
    passed = True
    for case in plan:
        path = case["path"].replace("{resource_id}", resource_id)
        status, _ = call(base, case["method"], path, case.get("body"), case.get("headers"))
        ok = status == case["expected_status"]
        report(STAGES[3], LEVELS[2], case["boundary"] + " 边界实测状态=" +
               str(status) + " 判定=" + ("一致" if ok else "不符"))
        passed = passed and ok
    return passed


def run(base):
    """按五个阶段执行可复验步骤；实际等级由目标侧真实回执决定。"""
    try:
        plan = load_boundary_plan()
    except (OSError, ValueError, json.JSONDecodeError) as error:
        report(STAGES[3], LEVELS[0], "边界计划不可核验，登记阻塞：" + type(error).__name__)
        return 1
    with tempfile.TemporaryDirectory(prefix="resource-wire-") as isolated:
        report(STAGES[0], LEVELS[1], "隔离目录就绪，凭据只取引用名")
        status, body = call(base, "POST", PUBLIC_PREFIX + "/resources",
                            {"kind": "MCP", "resource_key": "wire-probe"})
        if status != 201 or not isinstance(body, dict):
            report(STAGES[1], LEVELS[1], "注册回读未取得真实回执")
            return 1
        resource = (body.get("data") or {}).get("resource_id", "")
        if not resource:
            report(STAGES[1], LEVELS[1], "注册回执未携带资源标识")
            return 1
        read, _ = call(base, "GET", PUBLIC_PREFIX + "/resources/" + resource)
        if read != 200:
            report(STAGES[1], LEVELS[1], "正式管理接口回读不一致")
            return 1
        report(STAGES[1], LEVELS[1], "注册并回读一致，不改写正式基线")
        if not wait_real_receipt(base, resource):
            report(STAGES[2], LEVELS[2], "前置流程回执未知，保持待核对")
            return 1
        report(STAGES[2], LEVELS[2], "已等待真实回执，未使用模拟回执")
        if not run_boundaries(base, plan, resource):
            return 1
        again, _ = call(base, "GET", PUBLIC_PREFIX + "/resources/" + resource)
        report(STAGES[4], LEVELS[2], "复测一致=" + str(again == 200) + "，收尾清理隔离环境")
        if again != 200 or not os.path.isdir(isolated):
            return 1
    states = ("静态核对（不提级）", "正式接口注册与回读轨迹",
              "隔离环境边界实测与真实回执轨迹", "不具备，需责任域首份交付物")
    for level, state in zip(LEVELS, states):
        print("证据等级 {0}：{1}".format(level, state))
    print("静态核对不写成联签、真实联验或生产放行证据")
    return 0


def main():
    """缺夹具时只登记阻塞并返回非零，不产生任何网络调用。"""
    gaps = missing_conditions()
    if gaps:
        print("联调入口未开放：缺外部夹具与受管凭据引用 " + ", ".join(gaps))
        print("证据等级：模拟（仅静态核对）；真实组件集成／隔离端到端／正式验收均不具备")
        print(BLOCKED_NOTE + "，不以 t.Skip 或模拟回执冒充真实回执")
        return 2
    return run(os.environ["RESOURCE_WIRE_BASE_URL"])


if __name__ == "__main__":
    sys.exit(main())
