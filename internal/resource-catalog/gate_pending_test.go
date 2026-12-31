package resourcecatalog

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const (
	// 门禁待签路径，固定取值，口径以正式文档为准
	gatePendingPath = "../../docs/gate-pending.md"
	// 状态Default关闭，固定取值，口径以正式文档为准
	statusDefaultOff = "默认关闭"
	// 状态门禁待签，固定取值，口径以正式文档为准
	statusGatePending = "GATE_PENDING"
	// 下限Candidates，固定取值，口径以正式文档为准
	minCandidates = 16
	// 下限Gates，固定取值，口径以正式文档为准
	minGates = 20
	// 未知路径码，固定取值，口径以正式文档为准
	unknownPathCode = "404001"
)

// gatePendingRows 只取台账表格行，避免把「台账规则」正文中的示例措辞误判为提级。
func gatePendingRows(t *testing.T) []string {
	t.Helper()
	body, err := os.ReadFile(gatePendingPath)
	if err != nil {
		t.Fatalf("读取候选台账失败: %v", err)
	}
	rows := make([]string, 0, 32)
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "|") {
			rows = append(rows, line)
		}
	}
	return rows
}

// ledgerCells 去掉行内代码标记，便于按单元格比对状态与编号。
func ledgerCells(row string) []string {
	cells := strings.Split(strings.Trim(row, "|"), "|")
	for i, cell := range cells {
		cells[i] = strings.Trim(strings.TrimSpace(cell), "`")
	}
	return cells
}

// assertGatePendingCounts 校验默认关闭与待签条目数量不被削减。
func assertGatePendingCounts(t *testing.T, rows []string) {
	t.Helper()
	off, pending := 0, 0
	for _, row := range rows {
		for _, text := range ledgerCells(row) {
			switch text {
			case statusDefaultOff:
				off++
			case statusGatePending:
				pending++
			}
		}
	}
	// 11 项候选 + §6 增量与响应头均须默认关闭，门禁编号保持待签。
	if off < minCandidates || pending < minGates {
		t.Fatalf("台账条目不足: 默认关闭=%d 待签=%d", off, pending)
	}
}

// assertNoUpgradeWording 禁止表格行出现已启用／已签认等提级措辞。
func assertNoUpgradeWording(t *testing.T, rows []string) {
	t.Helper()
	upgrades := []string{"已启用", "已签认", "已冻结", "已放行", "已通过"}
	for _, row := range rows {
		for _, text := range ledgerCells(row) {
			for _, word := range upgrades {
				if strings.Contains(text, word) {
					t.Fatalf("台账提级: %q 含 %q", row, word)
				}
			}
		}
	}
}

func TestGatePendingLedgerIsNotUpgraded(t *testing.T) {
	rows := gatePendingRows(t)
	// 表驱动分别核对条目数量与提级措辞，任一子场景失败即视为台账被提级。
	cases := []struct {
		name  string
		check func(*testing.T, []string)
	}{
		{"条目数量", assertGatePendingCounts},
		{"提级措辞", assertNoUpgradeWording},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.check(t, rows) })
	}
}

func TestCandidateRoutesNotRegistered(t *testing.T) {
	f := setup(t)
	// 候选路径不挂载、不注册：未知路径一律 404001，不落到任何业务处理器。
	cases := []struct {
		name, method, path string
	}{
		{"评测数据集", http.MethodPost, "/internal/v1/evaluation-datasets"},
		{"评测运行", http.MethodPost, "/internal/v1/evaluation-runs"},
		{"生效绑定", http.MethodGet, "/internal/v1/active-bindings"},
		{"负责人集合", http.MethodPatch, "/internal/v1/resources/id-1/owners"},
		{"恢复门禁", http.MethodPost, "/internal/v1/delivery-bindings/id-1/blocks/id-2/restorations"},
		{"旧绑定别名", http.MethodGet, "/internal/v1/bindings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("候选被注册: status=%d", w.Code)
			}
			var body envelope
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("响应不是三字段信封: %v", err)
			}
			if body.Code != NotFound || !strings.Contains(w.Body.String(), unknownPathCode) {
				t.Fatalf("未知路径码不符: %s", w.Body.String())
			}
		})
	}
}
