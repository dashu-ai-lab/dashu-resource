#!/usr/bin/env python3
"""资源仓开发线静态检查：04 §5 代码约束、SQL 唯一入口与模块基线。

只检查本仓新增/修改的手写 Go 代码（git 工作区变更），不批量改写历史存量。
检查项：gofmt、本地代码包 import 使用完整模块路径、import 依次按 Golang 标准库／业务代码库／第三方库分组、
单行 120 列、函数 80 物理行、简体中文注释与 30% 有效注释行、
常量／类型／结构体成员逐项简体中文注释（含测试代码，精确到文件与行号）、
具名常量、表驱动 t.Run、禁用 gomonkey、禁止跨 module 导入 specconst、
database/<库名>/schema.sql 唯一入口以及 go.mod 模块名与 Go 指令。
"""

import re
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_COLUMNS = 120
MAX_FUNCTION_LINES = 80
MIN_COMMENT_RATIO = 0.30
TAB_WIDTH = 8
CJK = re.compile(r"[\u4e00-\u9fff]")
MAGIC_NUMBER = re.compile(r"(?<![\w.])\d{2,}(?![\w.])")
IMPORT_PATH = re.compile(r'^\s*(?:[A-Za-z_]\w*\s+)?"([^"]+)"')
IMPORT_ORDER = {"Golang 标准库": 0, "业务代码库": 1, "第三方库": 2}
LOCAL_MODULE = "github.com/dashu-ai-lab/dashu-resource"
LOCAL_PREFIX = LOCAL_MODULE + "/"
SHORT_PREFIX = "dashu-resource/"


def display_columns(line):
    """按显示列计：Tab 展开到 8 列制表位，全角字符按 2 列。"""
    columns = 0
    for char in line:
        if char == "\t":
            columns += TAB_WIDTH - columns % TAB_WIDTH
        elif unicodedata.east_asian_width(char) in ("W", "F"):
            columns += 2
        else:
            columns += 1
    return columns


def added_lines(path):
    """历史存量只检查本次新增/修改的行，新文件检查全部行。

    04 §5 明确「适用于新增和修改的手写 Go 代码」「不因本节一次性改写历史存量」，
    因此不把历史文件的既有英文注释、长行与魔幻数字算作本变更的违规。
    """
    result = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--unified=0", "HEAD", "--", str(path.relative_to(ROOT))],
        capture_output=True, text=True, check=True,
    )
    if not result.stdout.strip():
        return None
    numbers = set()
    for match in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", result.stdout, re.M):
        start = int(match.group(1))
        count = int(match.group(2) or 1)
        numbers.update(range(start, start + count))
    return numbers


def changed_go_files():
    """从 git 工作区变更中取手写 Go 文件及其受检行，生成代码与 vendor 不适用。"""
    result = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True, text=True, check=True,
    )
    files = []
    for line in result.stdout.splitlines():
        if len(line) < 4 or " -> " in line:
            continue
        path = line[3:].strip()
        if path.endswith(".go") and not path.startswith("vendor/"):
            full = ROOT / path
            if full.is_file():
                files.append((full, added_lines(full)))
    return files


def strip_literals(line):
    """粗略去掉字符串与行注释，避免把字段名或文案当魔幻数字。"""
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', line.split("//")[0])


def strip_line_comment(line):
    """剥离字符串字面量之外的行注释，避免把网址或文案误判为代码。"""
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote and (quote == "`" or line[index - 1] != "\\"):
                quote = None
        elif char in ('"', "'", "`"):
            quote = char
        elif line[index:index + 2] == "//":
            return line[:index]
    return line


def declaration_comments(path, lines, added, errors):
    """核对每个常量、类型声明与结构体成员逐项带简体中文注释。

    分组注释只能覆盖紧邻的下一项；逐项核对能指出具体文件与行号。
    单行结构体须展开以便逐项核对，函数体不进入判定。
    历史存量只判本次 diff 新增／修改行，新文件判全部行。
    """
    name = str(path.relative_to(ROOT))
    checked = lambda number: added is None or number in added

    def annotated(number):
        line = lines[number - 1]
        if strip_line_comment(line).strip() and "//" in line and CJK.search(line.rsplit("//", 1)[-1]):
            return True
        above = number - 2
        while above >= 0 and lines[above].strip().startswith("//"):
            if CJK.search(lines[above]):
                return True
            above -= 1
        return False

    const_block, struct_depth = False, 0
    for number, line in enumerate(lines, 1):
        stripped = strip_line_comment(line).strip()
        if stripped.startswith("const ("):
            const_block = True
            continue
        if const_block:
            if stripped == ")":
                const_block = False
            elif stripped and checked(number) and not annotated(number):
                errors.append(f"{name}:{number} 常量缺少简体中文注释")
            continue
        if struct_depth:
            struct_depth += stripped.count("{") - stripped.count("}")
            if struct_depth == 0:
                continue
            if stripped and not stripped.startswith("//") and checked(number):
                if not annotated(number):
                    errors.append(f"{name}:{number} 结构体成员缺少简体中文注释")
                # 04 §5 要求单行结构体展开，不把多个成员压在同一行。
                member = stripped.split("//")[0].strip()
                if re.match(r"^\w+(\s*,\s*\w+)+\s+", member):
                    errors.append(f"{name}:{number} 结构体成员须展开并逐项注释")
            continue
        if re.match(r"^const\s+\w+", stripped):
            if checked(number) and not annotated(number):
                errors.append(f"{name}:{number} 常量缺少简体中文注释")
            continue
        if re.match(r"^type\s+\w+", stripped):
            if checked(number) and not annotated(number):
                errors.append(f"{name}:{number} 类型声明缺少简体中文注释")
            if checked(number) and re.search(r"\bstruct\s*\{[^}]+\}", stripped):
                errors.append(f"{name}:{number} 单行结构体成员须展开并逐项注释")
            if stripped.endswith("struct {"):
                struct_depth = 1
    return errors


def import_kind(import_path):
    """本地代码包按完整模块前缀判业务代码库，其余按路径首段分组。"""
    if import_path == LOCAL_MODULE or import_path.startswith(LOCAL_PREFIX):
        return "业务代码库"
    first = import_path.split("/")[0]
    if first.startswith("dashu-"):
        return "业务代码库"
    if "." in first:
        return "第三方库"
    return "Golang 标准库"


def check_local_imports(path, lines, errors):
    """本地代码包 import SHALL 使用完整模块路径，短模块名一律拒绝。"""
    for number, line in enumerate(lines, 1):
        item = IMPORT_PATH.match(line)
        if item and item.group(1).startswith(SHORT_PREFIX):
            errors.append(f"{path.name}:{number} 本地包 import 须使用完整路径 {LOCAL_PREFIX}")


def check_import_groups(path, text, errors):
    """import 依次按标准库／业务代码库／第三方库分组，组间以空行分隔。"""
    match = re.search(r"^import \(\n(.*?)^\)", text, re.M | re.S)
    if not match:
        return
    groups, current = [], []
    for line in match.group(1).splitlines():
        if not line.strip():
            if current:
                groups.append(current)
                current = []
            continue
        item = IMPORT_PATH.match(line)
        if item:
            current.append(import_kind(item.group(1)))
    if current:
        groups.append(current)
    previous = -1
    for group in groups:
        kinds = set(group)
        if len(kinds) > 1:
            errors.append(f"{path.name} import 同一组内混用 {'／'.join(sorted(kinds))}")
        order = IMPORT_ORDER[next(iter(kinds))]
        if order <= previous:
            errors.append(f"{path.name} import 分组顺序不符："
                         "须依次 Golang 标准库／业务代码库／第三方库且各组之间空行分隔")
        previous = order


def check_file(path, added, errors):
    """单文件格式、行列、注释语言、具名常量与测试结构。"""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    check_import_groups(path, text, errors)
    check_local_imports(path, lines, errors)
    declaration_comments(path, lines, added, errors)
    checked = lambda number: added is None or number in added
    for number, line in enumerate(lines, 1):
        if checked(number) and display_columns(line) > MAX_COLUMNS:
            errors.append(f"{path.name}:{number} 单行 {display_columns(line)} 列 > {MAX_COLUMNS}")
    start = None
    for number, line in enumerate(lines, 1):
        if start is None and re.match(r"^func\s", line):
            start = number
        elif start is not None and line.strip() == "}":
            if number - start + 1 > MAX_FUNCTION_LINES:
                errors.append(f"{path.name}:{start} 函数 {number - start + 1} 行 > {MAX_FUNCTION_LINES}")
            start = None
    in_const = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("const ("):
            in_const = True
        elif in_const and stripped == ")":
            in_const = False
        comment = stripped.startswith("//") and not stripped.startswith("//go:")
        if checked(number) and comment and not CJK.search(stripped):
            # 04 §5 适用于含测试代码的手写 Go 代码，说明性注释统一简体中文。
            errors.append(f"{path.name}:{number} 说明性注释未使用简体中文")
        if checked(number) and not in_const and not path.name.endswith("_test.go") and \
                MAGIC_NUMBER.search(strip_literals(line)):
            errors.append(f"{path.name}:{number} 业务语义字面常量应定义为具名常量")
    if "gomonkey" in text:
        errors.append(f"{path.name} 禁用 GoMonkey 运行时打桩")
    if re.search(r'"(?:dashu-|github\.com/dashu-ai-lab/dashu-)(?!resource/)[^"]*/internal/platform/specconst"', text):
        errors.append(f"{path.name} 跨 Go module 导入其他服务 specconst")
    if path.name.endswith("_test.go"):
        for match in re.finditer(r"^func (Test\w+)\(", text, re.M):
            block = text[match.end():]
            next_test = re.search(r"^func Test\w+\(", block, re.M)
            body = block[:next_test.start()] if next_test else block
            if "t.Run(" not in body:
                errors.append(f"{path.name}:{match.group(1)} 未使用表驱动 t.Run 命名子场景")


def check_comment_ratio(production, errors):
    """生产 Go 代码按模块统计本次受检行的有效注释行占非空行比例。"""
    nonempty = comments = 0
    for path, added in production:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if added is not None and number not in added:
                continue
            stripped = line.strip()
            if not stripped:
                continue
            nonempty += 1
            if stripped.startswith("//") and not stripped.startswith("//go:"):
                comments += 1
    if nonempty and comments / nonempty < MIN_COMMENT_RATIO:
        errors.append(f"有效注释行 {comments}/{nonempty} < {MIN_COMMENT_RATIO:.0%}（按模块统计）")


def check_layout(errors):
    """SQL 唯一入口、无别名、模块名与 Go 指令冻结基线。"""
    database = ROOT / "database"
    directories = sorted(p for p in database.iterdir() if p.is_dir())
    if not directories:
        errors.append("database/ 下不存在逻辑库目录")
    for directory in directories:
        sql_files = sorted(p.name for p in directory.glob("*.sql"))
        if sql_files != ["schema.sql"]:
            errors.append(f"{directory.name}/ 的 SQL 基线不是唯一 schema.sql: {sql_files}")
    aliases = [p for p in database.rglob("*.sql") if p.name != "schema.sql"]
    if aliases:
        errors.append(f"存在 <库名>.sql 别名或第二套基线: {[str(p.name) for p in aliases]}")
    gomod = (ROOT / "go.mod").read_text(encoding="utf-8")
    if not re.search(r"^module " + re.escape(LOCAL_MODULE) + r"$", gomod, re.M):
        errors.append(f"go.mod 模块名不是 {LOCAL_MODULE}")
    if not re.search(r"^go 1\.24\.0$", gomod, re.M):
        errors.append("go.mod 的 Go 指令不是 1.24.0")


def main():
    errors = []
    files = changed_go_files()
    formatted = subprocess.run(
        ["gofmt", "-l"] + [str(path) for path, _ in files], capture_output=True, text=True,
    )
    if formatted.returncode != 0:
        errors.append(f"gofmt 执行失败: {formatted.stderr.strip()}")
    elif formatted.stdout.strip():
        errors.append(f"gofmt -l 未通过: {formatted.stdout.strip()}")
    for path, added in files:
        check_file(path, added, errors)
    check_comment_ratio([(path, added) for path, added in files if not path.name.endswith("_test.go")], errors)
    check_layout(errors)
    if errors:
        print("静态检查未通过：", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"静态检查通过：{len(files)} 个变更 Go 文件，database 唯一入口与 go.mod 基线已核对")
    return 0


if __name__ == "__main__":
    sys.exit(main())
