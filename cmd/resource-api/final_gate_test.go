package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// 最终门禁用例只作静态核对与阻塞登记，不作联签、真实联验或放行证据。
const (
	// 基线台账，固定取值，口径以正式文档为准
	baselineDoc = "../../docs/evidence-baseline.md"
	// 门禁待签台账，固定取值，口径以正式文档为准
	gatePendingDoc = "../../docs/gate-pending.md"
	// 联调Script，固定取值，口径以正式文档为准
	wireScript = "../../scripts/isolated_wire.py"
	// document根，固定取值，口径以正式文档为准
	documentRoot = "../../../dashu-document"
	// openspec根，固定取值，口径以正式文档为准
	openspecRoot = "../../../openspec"
	// 文档仓库中增补两项编码规范的授权提交，用于复核当次修改范围。
	approvedDocumentCommit = "74fa3abada65a19dc7b0ba8692f55841994b08d1"
)

func readFinalDoc(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取台账失败: %v", err)
	}
	return string(body)
}

func finalTableRows(body, section string) []string {
	rows := make([]string, 0, 24)
	inside := false
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "## ") {
			inside = strings.Contains(line, section)
		}
		if inside && strings.HasPrefix(strings.TrimSpace(line), "|") {
			rows = append(rows, line)
		}
	}
	return rows
}

func TestFinalQualityGateEvidence(t *testing.T) {
	body := readFinalDoc(t, baselineDoc)
	commands := []string{
		"gofmt -l", "python3 scripts/static_check.py",
		"go -C dashu-resource test ./... -count=1", "go -C dashu-resource vet ./...",
		"go -C dashu-resource test -race ./... -count=1",
		"openspec validate dashu-resource-dev --strict",
	}
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"六项门禁输出齐全", func(t *testing.T) {
			for _, command := range commands {
				if !strings.Contains(body, "`"+command+"`") {
					t.Fatalf("门禁输出缺失: %s", command)
				}
			}
			if !strings.Contains(body, "Progress: 4/4 artifacts complete") {
				t.Fatal("制品完成状态未记录")
			}
		}},
		{"阻塞项精确登记", func(t *testing.T) {
			for _, blocker := range []string{"隔离 PostgreSQL", "arm64 原生", "同条件复测"} {
				if !strings.Contains(body, blocker) {
					t.Fatalf("阻塞项未登记: %s", blocker)
				}
			}
		}},
		{"四级证据标注", func(t *testing.T) {
			for _, level := range []string{"模拟", "真实组件集成", "隔离端到端", "正式验收"} {
				if !strings.Contains(body, level) {
					t.Fatalf("证据等级缺失: %s", level)
				}
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestIsolatedWireEntryBlocked(t *testing.T) {
	script := readFinalDoc(t, wireScript)
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"五阶段与四级标注齐全", func(t *testing.T) {
			for _, stage := range []string{"自动隔离环境", "正式管理接口注册并回读数据",
				"补齐前置流程等待真实回执", "复测与收尾"} {
				if !strings.Contains(script, stage) {
					t.Fatalf("联调阶段缺失: %s", stage)
				}
			}
			for _, boundary := range []string{"正常", "无权", "撤权", "过期", "重复", "失败"} {
				if !strings.Contains(script, boundary) {
					t.Fatalf("边界覆盖缺失: %s", boundary)
				}
			}
		}},
		{"真实回执与六类边界非占位", func(t *testing.T) {
			for _, required := range []string{"RESOURCE_WIRE_BOUNDARY_PLAN",
				"load_boundary_plan", "wait_real_receipt", "run_boundaries",
				"expected_status", "time.sleep", "TERMINAL_STATUSES"} {
				if !strings.Contains(script, required) {
					t.Fatalf("联调入口缺少真实判定环节: %s", required)
				}
			}
			if strings.Contains(script, `"wire-operation"`) {
				t.Fatal("仍使用硬编码操作 ID 冒充真实回执")
			}
		}},
		{"密钥明文不进入脚本", func(t *testing.T) {
			for _, forbidden := range []string{"Bearer ", "secret=", "password=", "api_key_value"} {
				if strings.Contains(script, forbidden) {
					t.Fatalf("脚本出现明文密钥式样: %s", forbidden)
				}
			}
			if !strings.Contains(script, "X-Secret-Ref") {
				t.Fatal("未使用受管凭据引用名")
			}
		}},
		{"缺夹具非零退出且登记阻塞", func(t *testing.T) {
			cmd := exec.Command("python3", wireScript)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatal("缺夹具时联调入口未拒绝")
			}
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 2 {
				t.Fatalf("阻塞退出码不符: %v", err)
			}
			text := string(out)
			for _, required := range []string{"联调入口未开放", "登记为阻塞", "模拟"} {
				if !strings.Contains(text, required) {
					t.Fatalf("阻塞登记不完整: %s", text)
				}
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestDesignGateReviewStaysPending(t *testing.T) {
	body := readFinalDoc(t, baselineDoc)
	rows := finalTableRows(body, "设计侧判据核对")
	items := []string{"`RS1`", "`RS2`", "`RS3`", "`RS4`", "`RS5`", "`RS6`",
		"`RS7`", "`RS8`", "§6 五列·登记", "§6 五列·确切版本读回",
		"§6 五列·发布生效", "§6 五列·真实消费", "§6 五列·撤权拒绝",
		"`R-S1`", "`R-S2`", "`R-S3`"}
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"逐项状态与责任域", func(t *testing.T) {
			for _, item := range items {
				found := false
				for _, row := range rows {
					if !strings.Contains(row, item) {
						continue
					}
					found = true
					cells := strings.Split(strings.Trim(strings.TrimSpace(row), "|"), "|")
					if len(cells) < 4 || !strings.Contains(row, "GATE_PENDING") {
						t.Fatalf("逐项状态／差异／责任域不完整: %s", row)
					}
				}
				if !found {
					t.Fatalf("设计侧判据缺项: %s", item)
				}
			}
		}},
		{"台账未提级", func(t *testing.T) {
			for _, row := range rows {
				for _, word := range []string{"已启用", "已签认", "已冻结", "已放行", "已通过"} {
					if strings.Contains(row, word) {
						t.Fatalf("判据被提级: %s", row)
					}
				}
			}
			if !strings.Contains(body, "静态核对不写成联签、真实联验或放行证据") {
				t.Fatal("静态核对边界未登记")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestFinalGateNoSilentRewrites(t *testing.T) {
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"候选台账保持默认关闭与待签", func(t *testing.T) {
			body := readFinalDoc(t, gatePendingDoc)
			off := strings.Count(body, "默认关闭")
			pending := strings.Count(body, "GATE_PENDING")
			if off < 16 || pending < 20 {
				t.Fatalf("台账条目不足: 默认关闭=%d 待签=%d", off, pending)
			}
			for _, word := range []string{"已启用", "已签认", "已冻结", "已放行"} {
				for _, row := range strings.Split(body, "\n") {
					if strings.HasPrefix(strings.TrimSpace(row), "|") &&
						strings.Contains(row, word) {
						t.Fatalf("台账提级: %s", row)
					}
				}
			}
		}},
		{"正式文档仅含已授权增补行", func(t *testing.T) {
			out, err := exec.Command("git", "-c", "core.quotePath=false",
				"-C", documentRoot, "status", "--porcelain").Output()
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(out)) != "" {
				t.Fatalf("正式文档出现授权范围外改写: %s", out)
			}
			// 授权增补属于固定历史提交；后续提交不应改变这次授权核对的对象。
			history, err := exec.Command("git", "-C", documentRoot, "merge-base", "--is-ancestor",
				approvedDocumentCommit, "HEAD").CombinedOutput()
			if err != nil {
				t.Fatalf("正式文档 HEAD 不包含授权提交 %s（需获取完整相关历史）: %v %s",
					approvedDocumentCommit, err, history)
			}
			diff, err := exec.Command("git", "-C", documentRoot, "show", "--no-color", "--no-ext-diff",
				"--format=", approvedDocumentCommit, "--", "02-约束规范").Output()
			if err != nil {
				t.Fatalf("读取授权提交 %s 的增补差异失败: %v", approvedDocumentCommit, err)
			}
			allowed := []string{"+| 常量、结构体及成员注释 |", "+| 本地代码包 import 路径 |"}
			added := 0
			for _, line := range strings.Split(string(diff), "\n") {
				if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
					added++
					authorized := false
					for _, prefix := range allowed {
						if strings.HasPrefix(line, prefix) {
							authorized = true
							break
						}
					}
					if !authorized {
						t.Fatalf("出现授权范围外新增行: %s", line)
					}
				}
				if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
					t.Fatalf("正式文档出现删除行: %s", line)
				}
			}
			if added != len(allowed) {
				t.Fatalf("授权增补行数不符: %d", added)
			}
		}},
		{"主规格无改写", func(t *testing.T) {
			out, err := exec.Command("git", "-C", openspecRoot,
				"status", "--porcelain", "--", "specs").Output()
			if err != nil || strings.TrimSpace(string(out)) != "" {
				t.Fatalf("openspec/specs 出现改写: %s err=%v", out, err)
			}
		}},
		{"装配通过不等于放行", func(t *testing.T) {
			body := readFinalDoc(t, baselineDoc)
			if !strings.Contains(body, "不构成联签、真实联验或生产放行证据") {
				t.Fatal("证据等级边界未登记")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}
