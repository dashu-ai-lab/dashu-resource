package deliverypublication

import (
	"os"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// 阻断恢复用例只核对机制层裁决，不作逐入口实际拒绝或恢复门禁实证。
func blockRecord(id string) BlockRecord {
	return BlockRecord{BlockID: id, BindingID: pubBinding,
		Authority: "permission-authority", Reason: "停用"}
}

func recoveryGate() RecoveryGate {
	return RecoveryGate{Installed: true, Confirmed: true}
}

func samePageState() SamePageState {
	return SamePageState{OriginalCommandFound: true, SameVersionSealed: true,
		TargetReady: true, EvidenceReady: true, Authorized: true}
}

func TestBlockRegistrationAndSerialRuling(t *testing.T) {
	b := NewBlockLedger()
	first, err := b.RegisterBlock(blockRecord("block-1"))
	if err != nil || !first.Registered || first.Generation != 1 || first.Revision == "" {
		t.Fatalf("独立阻断登记失败: %+v err=%v", first, err)
	}
	t.Run("每项阻断独立记录且原子推进代次", func(t *testing.T) {
		second, err := b.RegisterBlock(blockRecord("block-2"))
		if err != nil || second.Generation == first.Generation ||
			second.Revision == first.Revision || b.BlockCount() != 2 {
			t.Fatalf("阻断未独立登记: %+v err=%v", second, err)
		}
		_, err = b.RegisterBlock(blockRecord("block-2"))
		assertPubCode(t, err, specconst.Conflict)
	})
	t.Run("200 登记不写成所有入口已拒绝", func(t *testing.T) {
		if first.EntriesRejected {
			t.Fatal("登记回执被写成入口已拒绝")
		}
		required := []string{"entry-a", "entry-b"}
		if b.AllEntriesRejected(required) {
			t.Fatal("缺逐入口回执却判定全部拒绝")
		}
		b.ConfirmEntry("entry-a")
		if b.AllEntriesRejected(required) {
			t.Fatal("部分确认被判为全覆盖")
		}
		b.ConfirmEntry("entry-b")
		if !b.AllEntriesRejected(required) {
			t.Fatal("逐入口实际拒绝回执未被计入")
		}
	})
	t.Run("激活先提交而后阻断否决新准入", func(t *testing.T) {
		c := NewBlockLedger()
		if err := c.SerialRuling(0, ""); err != nil {
			t.Fatal("初始门禁下激活被误拒")
		}
		out, err := c.RegisterBlock(blockRecord("block-4"))
		if err != nil {
			t.Fatal(err)
		}
		assertPubCode(t, c.SerialRuling(0, ""), specconst.Conflict)
		if err := c.SerialRuling(out.Generation, out.Revision); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("阻断先提交而旧修订激活后到被拒", func(t *testing.T) {
		c := NewBlockLedger()
		out, err := c.RegisterBlock(blockRecord("block-3"))
		if err != nil {
			t.Fatal(err)
		}
		assertPubCode(t, c.SerialRuling(0, ""), specconst.Conflict)
		if err := c.SerialRuling(out.Generation, out.Revision); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("封禁与撤权只能由原权威解除", func(t *testing.T) {
		assertPubCode(t, b.RemoveBlock("block-1", "delivery-domain"),
			specconst.Forbidden)
		if err := b.RemoveBlock("block-1", "permission-authority"); err != nil {
			t.Fatal(err)
		}
		if b.BlockCount() != 1 {
			t.Fatal("解除一项覆盖了其他拒绝")
		}
		assertPubCode(t, b.RemoveBlock("block-1", "permission-authority"),
			specconst.NotFound)
	})
}

func TestRecoveryGateRollbackAndDrift(t *testing.T) {
	gateCases := []struct {
		name   string
		mutate func(*RecoveryGate)
	}{
		{"门禁未安装", func(g *RecoveryGate) { g.Installed = false }},
		{"门禁未确认", func(g *RecoveryGate) { g.Confirmed = false }},
		{"重启后门禁丢失", func(g *RecoveryGate) { g.RestartLost = true }},
		{"验证结果超时", func(g *RecoveryGate) { g.TimedOut = true }},
		{"期间新增封禁", func(g *RecoveryGate) { g.NewBan = true }},
		{"迟到回执", func(g *RecoveryGate) { g.LateReceipt = true }},
		{"仍有其他阻断", func(g *RecoveryGate) { g.OtherBlocks = 1 }},
	}
	for _, tc := range gateCases {
		t.Run(tc.name, func(t *testing.T) {
			gate := recoveryGate()
			tc.mutate(&gate)
			assertPubCode(t, VerifyRecoveryGate(gate), specconst.Forbidden)
		})
	}
	t.Run("门禁确认且无异常才允许继续", func(t *testing.T) {
		if err := VerifyRecoveryGate(recoveryGate()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("回滚新计划新操作且不顺带解封", func(t *testing.T) {
		_, err := RollbackDecision(true, false)
		assertPubCode(t, err, specconst.Conflict)
		out, err := RollbackDecision(true, true)
		if err != nil || !out.NewPlanRequired || !out.NewOperationRequired ||
			out.UnblocksBounds || out.ReusesApproval || out.PhysicalDeletion {
			t.Fatalf("回滚裁决不符: %+v err=%v", out, err)
		}
	})
	t.Run("漂移隔离不改治理摘要且首期不物理删除", func(t *testing.T) {
		out := DriftDecision(true)
		if !out.IsolateAffectedEntries || !out.Alert ||
			out.GovernanceDigestChanged || out.PhysicalDeletion {
			t.Fatalf("漂移处置不符: %+v", out)
		}
	})
}

func TestDesignCasesLedger(t *testing.T) {
	path, status, grade := CaseLedgerContract()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	inSection := false
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "## ") {
			inSection = strings.Contains(line, "设计侧用例")
		}
		if inSection && strings.HasPrefix(strings.TrimSpace(line), "|") {
			rows = append(rows, line)
		}
	}
	cases := DesignCases()
	t.Run("四项设计侧用例逐项登记", func(t *testing.T) {
		for _, name := range cases {
			found := false
			for _, row := range rows {
				if !strings.Contains(row, name) {
					continue
				}
				found = true
				cells := strings.Split(strings.Trim(strings.TrimSpace(row), "|"), "|")
				if !strings.Contains(row, status) || !strings.Contains(row, grade) ||
					len(cells) < 5 {
					t.Fatalf("用例缺状态／差异／责任域／证据等级: %s", row)
				}
			}
			if !found {
				t.Fatalf("设计侧用例未登记: %s", name)
			}
		}
	})
	t.Run("静态核对不写成联签或放行证据", func(t *testing.T) {
		for _, row := range rows {
			for _, forbidden := range []string{"已联签", "已放行", "正式验收（实证）"} {
				if strings.Contains(row, forbidden) {
					t.Fatalf("台账提级: %s", row)
				}
			}
		}
		if !strings.Contains(string(body), "静态核对不写成联签、真实联验或生产放行证据") {
			t.Fatal("设计侧判据边界未登记")
		}
	})
}

func TestSealUnknownBlocksSamePage(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SamePageState)
		want   specconst.Code
	}{
		{"封存应答未知", func(s *SamePageState) {
			s.SealResponseUnknown = true
		}, specconst.UpstreamTimeout},
		{"资源域已封存但客户端未收妥", func(s *SamePageState) {
			s.ClientNotReceived = true
		}, specconst.UpstreamTimeout},
		{"原命令未查得", func(s *SamePageState) {
			s.OriginalCommandFound = false
		}, specconst.DependencyDown},
		{"未确证同一版本已封存", func(s *SamePageState) {
			s.SameVersionSealed = false
		}, specconst.DependencyDown},
		{"目标未齐备", func(s *SamePageState) { s.TargetReady = false },
			specconst.DependencyDown},
		{"证据未齐备", func(s *SamePageState) { s.EvidenceReady = false },
			specconst.DependencyDown},
		{"当前无权", func(s *SamePageState) { s.Authorized = false },
			specconst.DependencyDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := samePageState()
			tc.mutate(&state)
			out, err := ContinueSamePage(state)
			assertPubCode(t, err, tc.want)
			if out.PreviewCalls != 0 || out.SubmitCalls != 0 || out.PublishCalls != 0 {
				t.Fatalf("未查证却触发 69／70／发布: %+v", out)
			}
		})
	}
	t.Run("查证齐备后可继续 69 但不自动送审", func(t *testing.T) {
		out, err := ContinueSamePage(samePageState())
		if err != nil || out.PreviewCalls != 1 || out.SubmitCalls != 0 ||
			out.PublishCalls != 0 {
			t.Fatalf("同页办理边界不符: %+v err=%v", out, err)
		}
	})
}
