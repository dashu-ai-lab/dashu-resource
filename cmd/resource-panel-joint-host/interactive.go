package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	catalog "github.com/dashu-ai-lab/dashu-resource/internal/resource-catalog"
)

const (
	chatCheckPath     = "/internal/v1/interactive-model-check" // 仅接受 Identity 在线核验
	chatResource      = "100a15c8-f8cb-4d92-a923-609095d621a8" // V4 Pro 独立目录资源
	chatFlashResource = "d6816318-5b7c-483e-8925-2aaa651be481" // V4.1 Flash 独立目录资源
	chatLane          = "interactive-chat"                     // 不借用任务通道
)

// chatOpenRelease 是平台正式开放且路由就绪的独立对话发布，不绑定员工、角色或项目授权。
type chatOpenRelease struct {
	version    string // 封存版本
	digest     string // 版本摘要
	binding    string // 独立发布绑定
	runtimeRef string // 已装配的运行时引用
}

var chatOpenReleases = map[string]chatOpenRelease{
	chatResource: {
		version: "5d729d84-0cd4-4821-880b-a4a877026f90",
		digest:  "sha256:e338141df8dfa0b23f41191f5b304264b1b92689f8f3c658fda7580b17854136",
		binding: "8f0e19f9-4e52-44dd-9055-903b6849e7ab", runtimeRef: "deepseek-v4-pro-interactive",
	},
	chatFlashResource: {
		version: "b6c1a1a2-3f9c-4f8f-9f04-2c1a56b7e6d3",
		digest:  "sha256:ce4be5dc4c0f24b84357275d8de764a342e2b1c02af3297b7d7ceee99d45fb6c",
		binding: "4d2c2ec0-8ad3-4b57-93a1-6c58fbf9f0a7", runtimeRef: "deepseek-flash-interactive",
	},
}

// chatOpenReleaseQuery 只读平台发布与封存版本事实，不联结逐人授权表。
const chatOpenReleaseQuery = `SELECT p.state, p.compatibility, p.runtime_refs, v.state, v.digest ` +
	`FROM panel_joint.panel_publications p JOIN panel_joint.panel_versions v ` +
	`ON v.tenant_id = p.tenant_id AND v.environment_ref = p.environment_ref ` +
	`AND v.resource_id = $5::uuid AND v.id = $6 AND v.digest = $7 ` +
	`WHERE p.tenant_id = $1 AND p.environment_ref = $2 AND p.binding_id = $3::uuid AND p.generation = $4`

type chatCheck struct {
	Tenant      string `json:"tenant_id"`       // 已核验租户
	Environment string `json:"environment_ref"` // 已核验环境
	Employee    string `json:"employee_id"`     // 当前会话员工
	Resource    string `json:"resource_id"`     // 资源标识
	Version     string `json:"version_id"`      // 封存版本
	Digest      string `json:"digest"`          // 版本摘要
}

type chatPolicy struct {
	open     *sql.DB                        // 发布域只读池，平台开放发布证据
	bindings *catalog.PostgresPanelBindings // 主库发布指针
}

// allows 只核对已验真作用域、平台发布证据和在线执行绑定；不查个人模型授权。
func (s chatPolicy) allows(ctx context.Context, q chatCheck) bool {
	if q.Tenant != "local-test" || q.Environment != "local-managed" || q.Employee == "" ||
		s.open == nil || s.bindings == nil {
		return false
	}
	release, ok := chatOpenReleases[q.Resource]
	if !ok || q.Version != release.version || q.Digest != release.digest {
		return false
	}
	var pubState, compatibility, refs, verState, verDigest string
	err := s.open.QueryRowContext(ctx, chatOpenReleaseQuery, q.Tenant, q.Environment,
		release.binding, 1, q.Resource, q.Version, q.Digest).
		Scan(&pubState, &compatibility, &refs, &verState, &verDigest)
	if err != nil || pubState != "READY" || compatibility != "COMPATIBLE" || refs != release.runtimeRef ||
		verState != "SEALED" || verDigest != q.Digest {
		return false
	}
	fence := catalog.ExecutionBindingFence{
		Resource: q.Resource, Version: q.Version, Digest: q.Digest, Binding: release.binding, Generation: 1,
	}
	if s.bindings.CheckExecutionBindings(ctx, q.Tenant, q.Environment, chatLane,
		[]catalog.ExecutionBindingFence{fence}) != nil {
		return false
	}
	return ctx.Err() == nil
}

// 单独固定 Identity 客户端证书；控制面证书只能访问原目录分面。
func (s chatPolicy) guard(base http.Handler, controlPin, identityPin string) (http.Handler, error) {
	if identityPin == "" {
		return base, nil
	}
	if strings.EqualFold(controlPin, identityPin) {
		return nil, errors.New("interactive policy requires an independent Identity client certificate")
	}
	check, err := catalog.RequirePanelClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var q chatCheck
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		dec.DisallowUnknownFields()
		if r.Method != http.MethodPost || r.URL.EscapedPath() != chatCheckPath || r.URL.RequestURI() != chatCheckPath ||
			r.Header.Get("Content-Type") != "application/json" || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF ||
			!s.allows(r.Context(), q) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), identityPin)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == chatCheckPath {
			check.ServeHTTP(w, r)
			return
		}
		base.ServeHTTP(w, r)
	}), nil
}
