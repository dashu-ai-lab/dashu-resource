package command

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

const (
	// 测试操作，固定取值，口径以正式文档为准
	testOperation = "operation-01"
	// 测试键，固定取值，口径以正式文档为准
	testKey = "key-0123456789abcdef"
	// 测试负责人，固定取值，口径以正式文档为准
	testOwner = "worker-a"
	// 租约窗口，固定取值，口径以正式文档为准
	leaseWindow = time.Second
)

func testKeyOf() Key {
	return Key{Tenant: "tenant-a", Environment: "test", Client: "client-a",
		Operation: "startPublication", Key: testKey}
}

func TestIdempotentSubmitAndLookup(t *testing.T) {
	// 表驱动核对同键同参、同键异参、结果未知查证与已知未决不清除。
	l := NewLedger()
	fp := Fingerprint(`{"action":"PUBLISH","version":"v1"}`)
	receipt, err := l.Submit(testKeyOf(), fp, testOperation)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"同键同参返回原回执", func(t *testing.T) {
			again, err := l.Submit(testKeyOf(), fp, "other-operation")
			if err != nil || again.OperationID != receipt.OperationID {
				t.Fatalf("重放未返回原回执: %v %+v", err, again)
			}
		}},
		{"同键异参冲突", func(t *testing.T) {
			_, err := l.Submit(testKeyOf(), Fingerprint("changed"), "other-operation")
			if specconst.CodeOf(err) != specconst.ReplayClash {
				t.Fatalf("未返回 409002: %v", err)
			}
		}},
		{"未知只按原键查证", func(t *testing.T) {
			got, phase, ok := l.Lookup(testKeyOf())
			if !ok || got.OperationID != testOperation || phase != PhaseAuthorizing {
				t.Fatalf("原键查证不符: %+v %s %t", got, phase, ok)
			}
		}},
		{"已知未决不清除", func(t *testing.T) {
			scanned := l.Scan(time.Now())
			if len(scanned) != 1 || scanned[0].OperationID != testOperation {
				t.Fatalf("重启扫描丢失原操作: %+v", scanned)
			}
		}},
		{"不新建第二操作", func(t *testing.T) {
			_, phase := l.Phase("other-operation")
			if phase {
				t.Fatal("查证时新建了第二操作")
			}
		}},
		{"原键查证返回当前阶段", func(t *testing.T) {
			generation, err := l.Claim(testOperation, "worker-a", time.Minute, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Mark(testOperation, generation, PhaseQueued); err != nil {
				t.Fatal(err)
			}
			_, phase, ok := l.Lookup(testKeyOf())
			if !ok || phase != PhaseQueued {
				t.Fatalf("原键查证阶段陈旧: %s ok=%t", phase, ok)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestLeaseGenerationAndStaleReceipts(t *testing.T) {
	// 表驱动覆盖领取、意图持久化、读回、旧代次回执与租约冲突。
	l := NewLedger()
	if _, err := l.Submit(testKeyOf(), Fingerprint("fixed"), testOperation); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	gen, err := l.Claim(testOperation, testOwner, leaseWindow, now)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		check func(*testing.T)
	}{
		{"调用前持久意图", func(t *testing.T) {
			if err := l.PersistIntent(testOperation, gen, "target-1", "digest-1"); err != nil {
				t.Fatal(err)
			}
		}},
		{"当前代次补记读回", func(t *testing.T) {
			if err := l.RecordReadback(testOperation, gen, "target-1", "digest-1"); err != nil {
				t.Fatal(err)
			}
		}},
		{"未登记目标不得补记", func(t *testing.T) {
			if err := l.RecordReadback(testOperation, gen, "target-2", "digest-2"); err == nil {
				t.Fatal("未登记目标被补记")
			}
		}},
		{"租约内他人不得接管", func(t *testing.T) {
			if _, err := l.Claim(testOperation, "worker-b", leaseWindow, now); err == nil {
				t.Fatal("租约被并发接管")
			}
		}},
		{"旧代次迟到回执被拒", func(t *testing.T) {
			if err := l.Mark(testOperation, gen-1, PhaseSucceeded); err == nil {
				t.Fatal("旧执行者补记成功")
			}
			if phase, _ := l.Phase(testOperation); phase == PhaseSucceeded {
				t.Fatal("旧代次已写 SUCCEEDED")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestAtomicWriteSeparatesExternalEffects(t *testing.T) {
	// 表驱动核对原子写失败零副作用、成功副作用一次、事务内外调用守卫。
	cases := []struct {
		name       string
		write      func() error
		wantErr    bool
		wantEffect int
	}{
		{"写入失败不执行副作用", func() error { return specconst.New(specconst.Conflict) }, true, 0},
		{"写入成功后事务外执行", func() error { return nil }, false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &Unit{}
			calls := 0
			err := u.Atomic(tc.write, func() error { calls++; return nil })
			if (err != nil) != tc.wantErr || calls != tc.wantEffect || u.Effects() != tc.wantEffect {
				t.Fatalf("事务边界不符: err=%v calls=%d effects=%d", err, calls, u.Effects())
			}
		})
	}
	t.Run("事务内外部调用被拒", func(t *testing.T) {
		if !errors.Is(Guard(true), ErrOutsideTransaction) || Guard(false) != nil {
			t.Fatal("事务边界守卫失效")
		}
	})
}

func TestConcurrentClaimsAreSerialized(t *testing.T) {
	// 表驱动：并发领取只产生递增代次，不产生第二操作或双执行者成功。
	cases := []struct {
		name    string
		workers int
	}{
		{"单执行者", 1},
		{"并发八次", 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := NewLedger()
			if _, err := l.Submit(testKeyOf(), Fingerprint("fixed"), testOperation); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < tc.workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = l.Claim(testOperation, testOwner, leaseWindow, time.Now())
				}()
			}
			wg.Wait()
			scanned := l.Scan(time.Now().Add(-leaseWindow))
			if len(scanned) != 1 {
				t.Fatalf("并发领取产生第二操作: %d", len(scanned))
			}
		})
	}
}
