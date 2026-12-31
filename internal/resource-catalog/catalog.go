package resourcecatalog

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// Code 保持领域内已登记错误码的值类型，码表与可安全展示描述统一由 specconst 提供。
// 依赖适配器只在故障原因已知时返回 Code（或包装它），未知错误一律不对外暴露。
type Code int

// Error 只返回可安全展示描述，不拼接原因链或未知错误原文。
func (c Code) Error() string { return codeText(c) }

const (
	// 不合法Format，固定取值，口径以正式文档为准
	InvalidFormat Code = Code(specconst.InvalidFormat)
	// 缺失，固定取值，口径以正式文档为准
	Missing Code = Code(specconst.Missing)
	// 不合法，固定取值，口径以正式文档为准
	Invalid Code = Code(specconst.Invalid)
	// 该项登记值，固定取值，口径以正式文档为准
	Unauthorized Code = Code(specconst.Unauthorized)
	// 过期，固定取值，口径以正式文档为准
	Expired Code = Code(specconst.Expired)
	// 拒绝，固定取值，口径以正式文档为准
	Forbidden Code = Code(specconst.Forbidden)
	// 该项登记值，固定取值，口径以正式文档为准
	NotFound Code = Code(specconst.NotFound)
	// 版本Absent，固定取值，口径以正式文档为准
	VersionAbsent Code = Code(specconst.VersionAbsent)
	// 该项登记值，固定取值，口径以正式文档为准
	Conflict Code = Code(specconst.Conflict)
	// 重放Clash，固定取值，口径以正式文档为准
	ReplayClash Code = Code(specconst.ReplayClash)
	// 该项登记值，固定取值，口径以正式文档为准
	StaleETag Code = Code(specconst.StaleETag)
	// 内部，固定取值，口径以正式文档为准
	Internal Code = Code(specconst.Internal)
	// 数据库不可用，固定取值，口径以正式文档为准
	DatabaseDown Code = Code(specconst.DatabaseDown)
	// 策略不可用，固定取值，口径以正式文档为准
	PolicyDown Code = Code(specconst.PolicyDown)
	// 依赖不可用，固定取值，口径以正式文档为准
	DependencyDown Code = Code(specconst.DependencyDown)
)

// 带码错误设施是本仓唯一码表入口，领域层不再维护第二份描述映射。
// 传输层只做取码与描述映射，不从文案猜码、不改码、不泄露原因链原文。
// 同步错误满足 floor(code/1000)==HTTP，401 与 405 例外由宿主统一处理。
// 未知编号与裸错误一律收敛为服务内部错误，避免把下层细节写成业务结论。
// 层间包装沿用原码，便于原键查证、重启恢复与失败关闭分级。
// codeText 取唯一码表的可安全展示描述，未知编号收敛为服务内部错误。
func codeText(code Code) string { return specconst.MessageOf(specconst.New(specconst.Code(code))) }

// 登记范围与码表双重校验，缺描述或自造编号都不写成正式错误。
// registered 判定编号是否已登记，避免响应层从文案猜码或自造编号。
func registered(code Code) bool { return specconst.Registered(specconst.Code(code)) }

// Audience 由路由交给认证器，不接受请求头自报。
const (
	Management = "resource-catalog-management"
	Runtime    = "resource-catalog-runtime"
)

type Credentials struct{ Bearer, Delegation, Audience string }

// The authenticator must validate issuer, audience, expiry, tenant, environment
// and required delegation before producing a Principal. ScopeRevision describes
// the current authorized scope and is bound to cursors and runtime validators.
type Principal struct {
	Tenant, Environment, Client, Subject, Project, ScopeRevision string
}

type Access struct {
	Action, Engine, Project, OwnerRef, ResourceID, VersionID, Kind, Visibility, DataClass string
}

type Security interface {
	Authenticate(context.Context, Credentials) (Principal, error)
	Authorize(context.Context, Principal, Access) (bool, error)
}

// Sources must verify reference ownership and access before returning the source
// classification or an authoritative digest of an immutable source reference.
type Sources interface {
	Classify(context.Context, Principal, Registration) (string, error)
	Resolve(context.Context, Principal, Resource, string) (Source, error)
}

type Source struct{ Digest, DataClass string }

type ActiveBinding struct{ ResourceID, VersionID, CapabilityRef string }

// RuntimeBindings returns current publication bindings scoped to the verified
// principal, engine and project, plus the current policy revision. The catalog
// still checks the published version and performs object authorization itself.
type RuntimeBindings interface {
	Snapshot(context.Context, Principal, string, string) ([]ActiveBinding, string, error)
}

type Registration struct {
	Kind        string                     `json:"kind"`
	Name        string                     `json:"name"`
	Description string                     `json:"description"`
	OwnerRef    string                     `json:"owner_ref"`
	Visibility  string                     `json:"visibility"`
	DataClass   string                     `json:"data_class"`
	Spec        map[string]json.RawMessage `json:"spec"`
}

type Resource struct {
	ID string `json:"resource_id"`
	Registration
	UpdatedAt time.Time `json:"updated_at"`
}

type Reference struct {
	ResourceID string `json:"resource_id"`
	VersionID  string `json:"version_id"`
}

type Version struct {
	ID           string      `json:"version_id"`
	ResourceID   string      `json:"resource_id"`
	Status       string      `json:"status"`
	SourceRef    string      `json:"source_ref"`
	Digest       string      `json:"digest"`
	Dependencies []Reference `json:"dependency_refs"`
	ETag         string      `json:"etag"`
}

type versionInput struct {
	SourceRef    string      `json:"source_ref"`
	Dependencies []Reference `json:"dependency_refs"`
}

type runtimeItem struct {
	ResourceID    string `json:"resource_id"`
	VersionID     string `json:"version_id"`
	Kind          string `json:"kind"`
	CapabilityRef string `json:"capability_ref"`
}

// Catalog is the initial single-process implementation. The mutex serializes
// idempotency and writes in one transaction boundary. It is not a durable store.
type Catalog struct {
	security  Security
	sources   Sources
	bindings  RuntimeBindings
	cursorKey []byte
	mu        sync.RWMutex
	resources map[objectKey]Resource
	versions  map[objectKey]Version
	replays   map[commandKey]receipt
}

type scope struct{ Tenant, Environment string }
type objectKey struct {
	scope
	ID string
}
type commandKey struct {
	scope
	Client, Subject, Project, Operation, Key string
}
type receipt struct {
	fingerprint string
	result      any
}

func New(security Security, sources Sources, bindings RuntimeBindings) (*Catalog, error) {
	if security == nil || sources == nil || bindings == nil {
		return nil, specconst.New(specconst.DependencyDown)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Catalog{security: security, sources: sources, bindings: bindings, cursorKey: key,
		resources: make(map[objectKey]Resource), versions: make(map[objectKey]Version), replays: make(map[commandKey]receipt)}, nil
}

func (p Principal) key(id string) objectKey { return objectKey{scope{p.Tenant, p.Environment}, id} }

func (c *Catalog) resource(p Principal, id string) (Resource, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.resources[p.key(id)]
	return v, ok
}

func (c *Catalog) version(p Principal, id string) (Version, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.versions[p.key(id)]
	return v, ok
}

func (c *Catalog) permit(ctx context.Context, p Principal, access Access) (bool, error) {
	ok, err := c.security.Authorize(ctx, p, access)
	if err != nil {
		return false, adapterCode(err, PolicyDown)
	}
	return ok, nil
}

func (c *Catalog) require(ctx context.Context, p Principal, access Access, denial Code) error {
	ok, err := c.permit(ctx, p, access)
	if err != nil {
		return err
	}
	if !ok {
		return denial
	}
	return nil
}

func accessTo(action string, r Resource, version string) Access {
	return Access{Action: action, OwnerRef: r.OwnerRef, ResourceID: r.ID, VersionID: version,
		Kind: r.Kind, Visibility: r.Visibility, DataClass: r.DataClass}
}

func (c *Catalog) visible(ctx context.Context, p Principal, id string) (Resource, error) {
	r, ok := c.resource(p, id)
	if !ok {
		return Resource{}, NotFound
	}
	if err := c.require(ctx, p, accessTo("resource.read", r, ""), NotFound); err != nil {
		return Resource{}, err
	}
	return r, nil
}

func (c *Catalog) readVersion(ctx context.Context, p Principal, rid, vid string) (Resource, Version, error) {
	v, ok := c.version(p, vid)
	if !ok || (rid != "" && v.ResourceID != rid) {
		if rid != "" {
			if _, err := c.visible(ctx, p, rid); err != nil {
				return Resource{}, Version{}, err
			}
			return Resource{}, Version{}, VersionAbsent
		}
		return Resource{}, Version{}, NotFound
	}
	r, err := c.visible(ctx, p, v.ResourceID)
	if err != nil {
		return Resource{}, Version{}, err
	}
	if err := c.require(ctx, p, accessTo("resource.version.read", r, vid), NotFound); err != nil {
		return Resource{}, Version{}, err
	}
	return r, v, nil
}

func checkContext(ctx context.Context) error {
	if ctx.Err() != nil {
		return Internal
	}
	return nil
}

func replayKey(p Principal, operation, key string) commandKey {
	return commandKey{scope{p.Tenant, p.Environment}, p.Client, p.Subject, p.Project, operation, key}
}

func existing[T any](entries map[commandKey]receipt, key commandKey, fp string) (out T, hit bool, err error) {
	v, hit := entries[key]
	if !hit {
		return out, false, nil
	}
	if v.fingerprint != fp {
		return out, true, ReplayClash
	}
	return v.result.(T), true, nil
}

func (c *Catalog) register(ctx context.Context, p Principal, key string, in Registration) (Resource, error) {
	if err := prepareRegistration(&in); err != nil {
		return Resource{}, err
	}
	fp := fingerprint(in) // Hash caller intent before adding authoritative classification.
	args := Resource{Registration: in}
	if err := c.require(ctx, p, accessTo("resource.register", args, ""), Forbidden); err != nil {
		return Resource{}, err
	}
	class, err := c.sources.Classify(ctx, p, in)
	if err != nil {
		return Resource{}, adapterCode(err, DependencyDown)
	}
	if dataClasses[class] == 0 {
		return Resource{}, DependencyDown
	}
	if dataClasses[class] > dataClasses[in.DataClass] {
		in.DataClass = class
	}
	args.Registration = in
	if err := c.require(ctx, p, accessTo("resource.register", args, ""), Forbidden); err != nil {
		return Resource{}, err
	}
	if in.Kind == "SERVICE" {
		var refs []string
		_ = json.Unmarshal(in.Spec["related_code_ids"], &refs)
		for _, id := range refs {
			ref, ok := c.resource(p, id)
			if !ok || ref.Kind != "CODE" {
				return Resource{}, NotFound
			}
			if err := c.require(ctx, p, accessTo("resource.reference", ref, ""), NotFound); err != nil {
				return Resource{}, err
			}
		}
	}
	rk := replayKey(p, "register", key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if out, hit, err := existing[Resource](c.replays, rk, fp); hit {
		// Never return a historical snapshot under a different classification
		// than the one just authorized.
		if err == nil && in.DataClass != out.DataClass {
			return Resource{}, Conflict
		}
		return out, err
	}
	if err := checkContext(ctx); err != nil {
		return Resource{}, err
	}
	id, err := newID()
	if err != nil {
		return Resource{}, err
	}
	out := Resource{ID: id, Registration: in, UpdatedAt: time.Now().UTC().Truncate(time.Second)}
	c.resources[p.key(id)] = out
	c.replays[rk] = receipt{fp, out}
	return out, nil
}

func (c *Catalog) createVersion(ctx context.Context, p Principal, rid, key string, in versionInput) (Version, error) {
	if in.SourceRef == "" {
		return Version{}, Missing
	}
	if !opaqueRef(in.SourceRef) || len(in.Dependencies) > 32 {
		return Version{}, Invalid
	}
	if in.Dependencies == nil {
		in.Dependencies = []Reference{}
	}
	sort.Slice(in.Dependencies, func(i, j int) bool {
		a, b := in.Dependencies[i], in.Dependencies[j]
		if a.ResourceID != b.ResourceID {
			return a.ResourceID < b.ResourceID
		}
		return a.VersionID < b.VersionID
	})
	for i, dep := range in.Dependencies {
		if dep.ResourceID == "" || dep.VersionID == "" {
			return Version{}, Missing
		}
		if !validID(dep.ResourceID) || !validID(dep.VersionID) || (i != 0 && dep == in.Dependencies[i-1]) {
			return Version{}, Invalid
		}
	}
	r, err := c.visible(ctx, p, rid)
	if err != nil {
		return Version{}, err
	}
	if err = c.require(ctx, p, accessTo("resource.version.create", r, ""), Forbidden); err != nil {
		return Version{}, err
	}
	if err = c.checkDependencies(ctx, p, in.Dependencies, false); err != nil {
		return Version{}, err
	}
	src, err := c.source(ctx, p, r, in.SourceRef)
	if err != nil {
		return Version{}, err
	}
	rk, fp := replayKey(p, "create-version/"+rid, key), fingerprint(in)
	c.mu.Lock()
	defer c.mu.Unlock()
	if out, hit, err := existing[Version](c.replays, rk, fp); hit {
		if err == nil && out.Digest != src.Digest {
			return Version{}, Conflict
		}
		return out, err
	}
	if err = checkContext(ctx); err != nil {
		return Version{}, err
	}
	id, err := newID()
	if err != nil {
		return Version{}, err
	}
	out := Version{ID: id, ResourceID: rid, Status: "DRAFT", SourceRef: in.SourceRef, Digest: src.Digest, Dependencies: in.Dependencies}
	out.ETag = versionETag(out)
	c.versions[p.key(id)] = out
	c.replays[rk] = receipt{fp, out}
	return out, nil
}

func (c *Catalog) source(ctx context.Context, p Principal, r Resource, ref string) (Source, error) {
	src, err := c.sources.Resolve(ctx, p, r, ref)
	if err != nil {
		return Source{}, adapterCode(err, DependencyDown)
	}
	if !digestPattern.MatchString(src.Digest) || dataClasses[src.DataClass] == 0 {
		return Source{}, DependencyDown
	}
	// There is no resource edit endpoint in this slice: reject a source whose
	// classification would require changing the parent resource's policy scope.
	if dataClasses[src.DataClass] > dataClasses[r.DataClass] {
		return Source{}, Conflict
	}
	return src, nil
}

func (c *Catalog) seal(ctx context.Context, p Principal, rid, vid, key, match, expected string) (Version, error) {
	if expected == "" {
		return Version{}, Missing
	}
	if !digestPattern.MatchString(expected) {
		return Version{}, Invalid
	}
	r, v, err := c.readVersion(ctx, p, rid, vid)
	if err != nil {
		return Version{}, err
	}
	if err = c.require(ctx, p, accessTo("resource.version.seal", r, vid), Forbidden); err != nil {
		return Version{}, err
	}
	if err = c.checkDependencies(ctx, p, v.Dependencies, true); err != nil {
		return Version{}, err
	}
	src, err := c.source(ctx, p, r, v.SourceRef)
	if err != nil {
		return Version{}, err
	}
	rk, fp := replayKey(p, "seal/"+rid+"/"+vid, key), fingerprint([2]string{match, expected})
	c.mu.Lock()
	defer c.mu.Unlock()
	if out, hit, err := existing[Version](c.replays, rk, fp); hit {
		if err == nil && out.Digest != src.Digest {
			return Version{}, Conflict
		}
		return out, err
	}
	v = c.versions[p.key(vid)]
	if v.ETag != match {
		return Version{}, StaleETag
	}
	if v.Status != "DRAFT" || v.Digest != expected || v.Digest != src.Digest {
		return Version{}, Conflict
	}
	if err = checkContext(ctx); err != nil {
		return Version{}, err
	}
	v.Status = "SEALED"
	v.ETag = versionETag(v)
	c.versions[p.key(vid)] = v
	c.replays[rk] = receipt{fp, v}
	return v, nil
}

func (c *Catalog) checkDependencies(ctx context.Context, p Principal, refs []Reference, sealed bool) error {
	seen := make(map[Reference]bool)
	pending := append([]Reference(nil), refs...)
	for len(pending) > 0 {
		ref := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[ref] {
			continue
		}
		if len(seen) >= 1024 {
			return Conflict
		}
		seen[ref] = true
		if err := checkContext(ctx); err != nil {
			return err
		}
		r, v, err := c.readVersion(ctx, p, ref.ResourceID, ref.VersionID)
		if errors.Is(err, VersionAbsent) {
			return NotFound
		}
		if err != nil {
			return err
		}
		if err = c.require(ctx, p, accessTo("resource.reference", r, v.ID), NotFound); err != nil {
			return err
		}
		if sealed && v.Status != "SEALED" {
			return Conflict
		}
		pending = append(pending, v.Dependencies...)
	}
	return nil
}

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var dataClasses = map[string]int{"PUBLIC": 1, "INTERNAL": 2, "RESTRICTED": 3}
var specs = map[string][]string{
	"MCP": {"connection_ref", "tool_manifest_ref"}, "SKILL": {"artifact_ref", "engine"},
	"PLUGIN": {"artifact_ref", "engine"}, "CODE": {"code_path"},
	"SERVICE": {"related_code_ids", "test_deployment_ref", "production_deployment_ref"}, "WORKFLOW": {"workflow_ref"},
}

func prepareRegistration(in *Registration) error {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	if in.Kind == "" || in.Name == "" || in.Description == "" || in.OwnerRef == "" || in.Spec == nil {
		return Missing
	}
	keys, ok := specs[in.Kind]
	if !ok || !validText(in.Name, 60) || !validText(in.Description, 400) || !opaqueRef(in.OwnerRef) {
		return Invalid
	}
	if in.Visibility == "" {
		in.Visibility = "PRIVATE"
	}
	if in.DataClass == "" {
		in.DataClass = "INTERNAL"
	}
	if (in.Visibility != "PRIVATE" && in.Visibility != "TEAM" && in.Visibility != "COMPANY") || dataClasses[in.DataClass] == 0 {
		return Invalid
	}
	fields := make(map[string]string)
	var refs []string
	for _, field := range keys {
		raw, ok := in.Spec[field]
		if !ok {
			return Missing
		}
		if field == "related_code_ids" {
			if json.Unmarshal(raw, &refs) != nil || refs == nil {
				return InvalidFormat
			}
			seen := make(map[string]bool)
			for _, id := range refs {
				if !validID(id) || seen[id] {
					return Invalid
				}
				seen[id] = true
			}
			sort.Strings(refs)
			in.Spec[field], _ = json.Marshal(refs)
			continue
		}
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return InvalidFormat
		}
		if field == "code_path" {
			if !safePath(*value) {
				return Invalid
			}
		} else if !opaqueRef(*value) {
			return Invalid
		}
		fields[field] = *value
		in.Spec[field], _ = json.Marshal(*value)
	}
	if len(in.Spec) != len(keys) {
		return Invalid
	}
	if in.Kind == "SERVICE" && fields["test_deployment_ref"] == fields["production_deployment_ref"] {
		return Invalid
	}
	return nil
}

func validText(v string, max int) bool {
	if v == "" || !utf8.ValidString(v) || utf8.RuneCountInString(v) > max {
		return false
	}
	return strings.IndexFunc(v, unicode.IsControl) < 0
}
func validID(s string) bool {
	return validText(s, 128) && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "/\\?#")
}
func opaqueRef(s string) bool {
	return validText(s, 128) && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "@?#\\") && !strings.Contains(s, "://")
}
func safePath(s string) bool {
	if !validText(s, 512) || strings.TrimSpace(s) != s || strings.ContainsAny(s, "\\@?#%") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.IsAbs() {
		return u.Scheme == "https" && u.Hostname() != "" && u.Path != ""
	}
	return u.Host == "" && !strings.HasPrefix(s, "/") && u.Opaque == "" && u.Path != ""
}
func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func fingerprint(v any) string {
	b, _ := json.Marshal(v) // All callers pass internal JSON-compatible types.
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func versionETag(v Version) string { v.ETag = ""; return `"` + fingerprint(v) + `"` }
func adapterCode(err error, fallback Code) Code {
	var code Code
	if errors.As(err, &code) && registered(code) {
		return code
	}
	return fallback
}

type pageFilter struct {
	Last, Kind, Query string
	Limit             int
}

func (c *Catalog) encodeCursor(p Principal, f pageFilter) string {
	body, _ := json.Marshal(f)
	mac := hmac.New(sha256.New, c.cursorKey)
	_, _ = mac.Write([]byte(fingerprint(p)))
	_, _ = mac.Write(body)
	return base64.RawURLEncoding.EncodeToString(append(mac.Sum(nil), body...))
}
func (c *Catalog) decodeCursor(p Principal, token string, want pageFilter) (string, error) {
	if token == "" || len(token) > 2048 {
		return "", Invalid
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) <= sha256.Size {
		return "", Invalid
	}
	mac := hmac.New(sha256.New, c.cursorKey)
	_, _ = mac.Write([]byte(fingerprint(p)))
	_, _ = mac.Write(b[sha256.Size:])
	if !hmac.Equal(b[:sha256.Size], mac.Sum(nil)) {
		return "", Invalid
	}
	var f pageFilter
	if json.Unmarshal(b[sha256.Size:], &f) != nil || f.Kind != want.Kind || f.Query != want.Query || f.Limit != want.Limit || !validID(f.Last) {
		return "", Invalid
	}
	return f.Last, nil
}

func (c *Catalog) list(ctx context.Context, p Principal, f pageFilter) ([]Resource, *string, error) {
	if err := c.require(ctx, p, Access{Action: "resource.list"}, Forbidden); err != nil {
		return nil, nil, err
	}
	c.mu.RLock()
	candidate := make([]Resource, 0)
	for key, r := range c.resources {
		if key.scope != (scope{p.Tenant, p.Environment}) || r.ID <= f.Last || (f.Kind != "" && r.Kind != f.Kind) {
			continue
		}
		if f.Query != "" && !strings.Contains(strings.ToLower(r.Name), f.Query) && !strings.Contains(strings.ToLower(r.Description), f.Query) {
			continue
		}
		candidate = append(candidate, r)
	}
	c.mu.RUnlock()
	sort.Slice(candidate, func(i, j int) bool { return candidate[i].ID < candidate[j].ID })
	out := make([]Resource, 0)
	for _, r := range candidate {
		ok, err := c.permit(ctx, p, accessTo("resource.read", r, ""))
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		if len(out) == f.Limit {
			f.Last = out[len(out)-1].ID
			next := c.encodeCursor(p, f)
			return out, &next, nil
		}
		out = append(out, r)
	}
	return out, nil, nil
}

func (c *Catalog) runtime(ctx context.Context, p Principal, engine, project string) ([]runtimeItem, string, error) {
	if err := c.require(ctx, p, Access{Action: "catalog.read", Engine: engine, Project: project}, Forbidden); err != nil {
		return nil, "", err
	}
	bindings, revision, err := c.bindings.Snapshot(ctx, p, engine, project)
	if err != nil {
		return nil, "", adapterCode(err, DependencyDown)
	}
	if !validText(revision, 128) {
		return nil, "", DependencyDown
	}
	items := make([]runtimeItem, 0)
	seen := make(map[Reference]bool)
	for _, b := range bindings {
		r, rok := c.resource(p, b.ResourceID)
		v, vok := c.version(p, b.VersionID)
		if !rok || !vok || v.ResourceID != r.ID || v.Status != "SEALED" {
			continue
		}
		ref := Reference{r.ID, v.ID}
		if seen[ref] {
			continue
		}
		if !opaqueRef(b.CapabilityRef) {
			return nil, "", DependencyDown
		}
		a := accessTo("catalog.invoke", r, v.ID)
		a.Engine = engine
		a.Project = project
		allowed, err := c.permit(ctx, p, a)
		if err != nil {
			return nil, "", err
		}
		if !allowed {
			continue
		}
		if err = c.checkDependencies(ctx, p, v.Dependencies, true); err != nil {
			if errors.Is(err, NotFound) || errors.Is(err, Conflict) {
				continue
			}
			return nil, "", err
		}
		seen[ref] = true
		items = append(items, runtimeItem{r.ID, v.ID, r.Kind, b.CapabilityRef})
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.ResourceID != b.ResourceID {
			return a.ResourceID < b.ResourceID
		}
		return a.VersionID < b.VersionID
	})
	return items, revision, nil
}
