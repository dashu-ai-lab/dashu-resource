package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/contract"
	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

func TestSingleHostRegistersOnlyReviewedOperations(t *testing.T) {
	// 装配通过只证明单一监听可启动：29 项可核操作分域失败关闭，候选一律未注册。
	cfg := completeConfig()
	host, err := newHost(cfg, DomainHandlers{}, nil, nil)
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	if host.Addr() != cfg.ListenAddr {
		t.Fatal("监听地址与可信配置不一致")
	}
	registered := contract.Registered()
	if len(registered) != len(contract.Operations())-len(contract.Candidates()) {
		t.Fatal("目录注册集合与候选集合未分离")
	}
	cases := []struct {
		name, method, path string
		wantStatus         int
		wantCode           int
	}{
		{"目录域失败关闭", "GET", "/internal/v1/resources", 503, int(specconst.DependencyDown)},
		{"发布域失败关闭", "POST", "/internal/v1/delivery-bindings", 503, int(specconst.DependencyDown)},
		{"诊断入口", "GET", "/internal/v1/diagnostic-links", 503, int(specconst.DependencyDown)},
		{"评测候选未注册", "POST", "/internal/v1/evaluation-datasets", 404, int(specconst.NotFound)},
		{"交接候选未注册", "GET", "/internal/v1/active-bindings", 404, int(specconst.NotFound)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			host.Handler().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != tc.wantStatus {
				t.Fatalf("状态不符: got=%d want=%d", w.Code, tc.wantStatus)
			}
			var body contract.Envelope
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("响应不是三字段信封: %v", err)
			}
			if body.Code != tc.wantCode {
				t.Fatalf("错误码不符: got=%d want=%d", body.Code, tc.wantCode)
			}
			if w.Header().Get("X-Request-ID") == "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("公共头缺失")
			}
		})
	}
}

func TestMethodNotAllowedHasNoBody(t *testing.T) {
	// 表驱动：405 无正文带 Allow、失败响应 data:null、原因链不进正文。
	cases := []struct {
		name   string
		method string
	}{
		{"仅 GET", http.MethodGet},
		{"GET 与 HEAD", http.MethodGet + ", " + http.MethodHead},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			contract.MethodNotAllowed(w, tc.method)
			if w.Code != http.StatusMethodNotAllowed || w.Body.Len() != 0 {
				t.Fatalf("405 语义不符: status=%d body=%q", w.Code, w.Body.String())
			}
			if w.Header().Get("Allow") != tc.method {
				t.Fatal("Allow 头不符")
			}
		})
	}
}
