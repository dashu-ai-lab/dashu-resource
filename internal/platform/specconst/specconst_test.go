package specconst

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCodedErrorsAcrossLayers(t *testing.T) {
	// 表驱动覆盖裸错误、跨层包装、未登记编号与原因链脱敏四类场景。
	cases := []struct {
		name     string
		err      error
		wantCode Code
		wantText string
	}{
		{"裸错误上抛", errors.New("内部细节不应展示"), Internal, texts[Internal]},
		{"跨层包装沿用原码", fmt.Errorf("外层: %w", Wrap(ReplayClash, errors.New("同键异参"))),
			ReplayClash, texts[ReplayClash]},
		{"未登记编号收敛", New(499999), Internal, texts[Internal]},
		{"原因链不进描述", Wrap(PolicyDown, errors.New("授权服务 10.0.0.1 拒绝")),
			PolicyDown, texts[PolicyDown]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CodeOf(tc.err); got != tc.wantCode {
				t.Fatalf("取码不符: got=%d want=%d", got, tc.wantCode)
			}
			if got := MessageOf(tc.err); got != tc.wantText {
				t.Fatalf("描述不符: got=%q", got)
			}
			message := MessageOf(tc.err)
			if strings.Contains(message, "内部细节") || strings.Contains(message, "10.0.0.1") {
				t.Fatal("原因链原文进入可展示描述")
			}
		})
	}
}

func TestStatusMatchesHTTP(t *testing.T) {
	// 同步错误前三位必须等于 HTTP 状态，防止码表与响应映射漂移。
	cases := []struct {
		name string
		code Code
		want int
	}{
		{"结构输入", InvalidFormat, 400},
		{"陈旧修订", StaleETag, 412},
		{"依赖不可用", DependencyDown, 503},
		{"上游超时", UpstreamTimeout, 504},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !Registered(tc.code) {
				t.Fatalf("编号未登记: %d", tc.code)
			}
			if got := Status(tc.code); got != tc.want {
				t.Fatalf("状态不符: got=%d want=%d", got, tc.want)
			}
		})
	}
}
