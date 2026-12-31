package workflowpublication

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type authorizerFunc func(context.Context, LookupActor, LookupTarget) error

func (f authorizerFunc) AuthorizeLookup(ctx context.Context, actor LookupActor, target LookupTarget) error {
	return f(ctx, actor, target)
}

type snapshotFunc func(context.Context, LookupBinding) (LookupSnapshot, error)

func (f snapshotFunc) ReadLookup(ctx context.Context, b LookupBinding) (LookupSnapshot, error) {
	return f(ctx, b)
}

func TestLookupServiceAuthorization(t *testing.T) {
	depFailure := errors.New("dependency internal error")
	tests := []struct {
		name     string
		mutate   func(*LookupBinding)
		authErr  error
		cancelAt string
		noReader bool
		wantErr  error
		calls    []string
	}{
		{name: "缺员工", mutate: func(b *LookupBinding) { b.Actor.Employee = "" }, wantErr: ErrUnauthorized},
		{name: "原键含换行", mutate: func(b *LookupBinding) { b.Command.Key = "\n" }, wantErr: ErrLookupInput},
		{name: "没有快照依赖", noReader: true, wantErr: ErrLookupUnavailable},
		{name: "撤权先于读取", authErr: ErrUnauthorized, wantErr: ErrUnauthorized, calls: []string{"auth"}},
		{name: "授权依赖故障", authErr: depFailure, wantErr: ErrLookupUnavailable, calls: []string{"auth"}},
		{name: "请求先取消", cancelAt: "before", wantErr: ErrLookupUnavailable},
		{name: "验权后取消", cancelAt: "auth", wantErr: ErrLookupUnavailable, calls: []string{"auth"}},
		{name: "读取后取消", cancelAt: "read", wantErr: ErrLookupUnavailable, calls: []string{"auth", "read"}},
		{name: "允许才读取", calls: []string{"auth", "read"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := lookupTestBinding()
			if tt.mutate != nil {
				tt.mutate(&b)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancelAt == "before" {
				cancel()
			}
			var calls []string
			auth := authorizerFunc(func(_ context.Context, a LookupActor, target LookupTarget) error {
				calls = append(calls, "auth")
				if a != b.Actor || target != b.Command.Target {
					t.Fatal("授权参数偏离原意图")
				}
				if tt.cancelAt == "auth" {
					cancel()
				}
				return tt.authErr
			})
			var reader LookupSnapshotReader
			if !tt.noReader {
				read := func(_ context.Context, got LookupBinding) (LookupSnapshot, error) {
					calls = append(calls, "read")
					if got != b {
						t.Fatal("查证参数偏离原意图")
					}
					if tt.cancelAt == "read" {
						cancel()
					}
					e := completeEvidence()
					e.Record = Unverified
					return LookupSnapshot{b, e}, nil
				}
				reader = snapshotFunc(read)
			}
			got, err := NewLookupService(auth, reader).Lookup(ctx, b.Actor, b.Command)
			if got != (Result{Decision: Unknown}) || !errors.Is(err, tt.wantErr) {
				t.Fatalf("Lookup() = (%+v, %v), want (UNKNOWN, %v)", got, err, tt.wantErr)
			}
			if !slices.Equal(calls, tt.calls) {
				t.Fatalf("调用顺序 %v, want %v", calls, tt.calls)
			}
		})
	}
}

func TestLookupServiceSnapshot(t *testing.T) {
	accepted := Result{Decision: Accepted, OperationID: "gov-op"}
	unknown := Result{Decision: Unknown}
	tests := []struct {
		name   string
		mutate func(*LookupSnapshot)
		depErr error
		want   Result
		err    error
	}{
		{"恢复原回执", nil, nil, accepted, nil},
		{"错环境不披露", func(s *LookupSnapshot) { s.Binding.Actor.Environment = "other" }, nil,
			unknown, ErrTargetMismatch},
		{"错员工不披露", func(s *LookupSnapshot) { s.Binding.Actor.Employee = "other" }, nil,
			unknown, ErrTargetMismatch},
		{"错原键不披露", func(s *LookupSnapshot) { s.Binding.Command.Key = "other" }, nil,
			unknown, ErrTargetMismatch},
		{"目标未验证", func(s *LookupSnapshot) { s.Evidence.TargetMatched = false }, nil,
			unknown, ErrTargetMismatch},
		{"读取报错不采信部分结果", nil, errors.New("store unavailable"), unknown, ErrLookupUnavailable},
		{"权威缺失证明", func(s *LookupSnapshot) {
			s.Evidence.Record, s.Evidence.OperationID = NoRegistrationAndNoPendingConsumption, ""
		}, nil, Result{Decision: Absent}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := lookupTestBinding()
			auth := authorizerFunc(func(context.Context, LookupActor, LookupTarget) error { return nil })
			reader := snapshotFunc(func(_ context.Context, b LookupBinding) (LookupSnapshot, error) {
				e := completeEvidence()
				e.Authorized, e.Record, e.OperationID = false, AcceptedAndConsumed, "gov-op"
				snapshot := LookupSnapshot{b, e}
				if tt.mutate != nil {
					tt.mutate(&snapshot)
				}
				return snapshot, tt.depErr
			})
			got, err := NewLookupService(auth, reader).Lookup(context.Background(), b.Actor, b.Command)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("Lookup() = (%+v, %v), want (%+v, %v)", got, err, tt.want, tt.err)
			}
		})
	}
}

// lookupTestBinding 为测试构造受信身份和原发布意图，不需要真实凭据。
func lookupTestBinding() LookupBinding {
	return LookupBinding{
		Actor: LookupActor{Service: "definition", Employee: "employee", Tenant: "tenant", Environment: "dev"},
		Command: LookupCommand{Key: "def-op", Target: LookupTarget{
			ReleaseTargetRef: "plan", WorkflowID: "workflow", VersionID: "version",
			DefinitionDigest: "definition-digest", ManifestDigest: "manifest-digest",
		}},
	}
}
