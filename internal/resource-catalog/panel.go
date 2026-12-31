package resourcecatalog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"
)

// PanelResourcePath is separate from the legacy registration read model.
const PanelResourcePath = "/internal/v1/panel/resources"

type PanelAuthenticator interface {
	Authenticate(context.Context, Credentials) (Principal, error)
}

// PanelSubject is the verified identity, not a resource role or group grant.
type PanelSubject struct{ Tenant, Environment, Employee string }

type PanelAuthorizedScope struct {
	Subject           PanelSubject
	Project, Revision string
}

// PanelScopeAuthority must resolve current access scope and its revision from
// the owning policy. The revision must change whenever cursor scope changes.
type PanelScopeAuthority interface {
	ResolvePanelScope(context.Context, PanelSubject) (PanelAuthorizedScope, error)
}

const panelIdentityPath = "/internal/v1/identity/resource-catalog-credential-verifications"

var panelServiceToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type PanelIdentityConfig struct {
	Origin, Tenant, Environment string
	CA                          []byte
	Certificate                 tls.Certificate
}

type PanelIdentity struct {
	endpoint, tenant, environment string
	scopes                        PanelScopeAuthority
	client                        *http.Client
}

// NewPanelIdentity is limited to the isolated loopback Identity pilot. It uses
// its own mTLS transport and never checks task credentials or caches a verdict.
func NewPanelIdentity(cfg PanelIdentityConfig, scopes PanelScopeAuthority) (*PanelIdentity, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || cfg.Origin != "https://"+u.Host {
		return nil, errors.New("catalog identity requires the loopback HTTPS origin")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	roots := x509.NewCertPool()
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || !panelID(cfg.Tenant) || !panelID(cfg.Environment) ||
		scopes == nil || len(cfg.Certificate.Certificate) == 0 || cfg.Certificate.PrivateKey == nil || !roots.AppendCertsFromPEM(cfg.CA) {
		return nil, errors.New("catalog identity requires dedicated mTLS credentials, tenant, environment and a live scope authority")
	}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cfg.Certificate}},
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 4 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &PanelIdentity{cfg.Origin + panelIdentityPath, cfg.Tenant, cfg.Environment, scopes, client}, nil
}

func (p *PanelIdentity) CloseIdleConnections() { p.client.CloseIdleConnections() }

func (p *PanelIdentity) Authenticate(ctx context.Context, c Credentials) (Principal, error) {
	if c.Audience != Management || !panelServiceToken.MatchString(c.Bearer) || !validText(c.Delegation, 4096) {
		return Principal{}, Unauthorized
	}
	body, err := json.Marshal(map[string]string{"audience": Management, "service_token": c.Bearer, "delegation": c.Delegation})
	if err != nil {
		return Principal{}, PolicyDown
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return Principal{}, PolicyDown
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(r)
	if err != nil {
		return Principal{}, PolicyDown
	}
	defer res.Body.Close()
	subject, err := readPanelSubject(res, p.tenant, p.environment)
	if err != nil {
		return Principal{}, err
	}
	scope, err := p.currentScope(ctx, subject)
	if err != nil {
		return Principal{}, err
	}
	return Principal{Tenant: subject.Tenant, Environment: subject.Environment, Client: "control-plane-api",
		Subject: subject.Employee, Project: scope.Project, ScopeRevision: scope.Revision}, nil
}

func (p *PanelIdentity) currentScope(ctx context.Context, subject PanelSubject) (PanelAuthorizedScope, error) {
	if ctx.Err() != nil {
		return PanelAuthorizedScope{}, PolicyDown
	}
	scope, err := p.scopes.ResolvePanelScope(ctx, subject)
	if ctx.Err() != nil {
		return PanelAuthorizedScope{}, PolicyDown
	}
	if errors.Is(err, Forbidden) {
		return PanelAuthorizedScope{}, Forbidden
	}
	if err != nil || scope.Subject != subject || !panelID(scope.Revision) || (scope.Project != "" && !panelID(scope.Project)) {
		return PanelAuthorizedScope{}, PolicyDown
	}
	return scope, nil
}

// Re-read the owning scope, not Identity credentials. A changed revision invalidates
// an in-flight projection; it cannot be transparently replayed under a new scope.
func (p *PanelIdentity) confirmPanelScope(ctx context.Context, actor Principal) error {
	scope, err := p.currentScope(ctx, PanelSubject{Tenant: actor.Tenant, Environment: actor.Environment, Employee: actor.Subject})
	if err != nil {
		return err
	}
	if scope.Project != actor.Project || scope.Revision != actor.ScopeRevision {
		return PolicyDown
	}
	return nil
}

func readPanelSubject(res *http.Response, tenant, environment string) (PanelSubject, error) {
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.Header.Get("Cache-Control") != "no-store" {
		return PanelSubject{}, PolicyDown
	}
	const max = 4096
	body, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || len(body) > max || !utf8.Valid(body) {
		return PanelSubject{}, PolicyDown
	}
	out := panelIdentityObject(body, 3)
	var code *Code
	var message string
	if out == nil || json.Unmarshal(out["code"], &code) != nil ||
		code == nil || json.Unmarshal(out["message"], &message) != nil || message == "" {
		return PanelSubject{}, PolicyDown
	}
	if bytes.Equal(bytes.TrimSpace(out["data"]), []byte("null")) {
		if (res.StatusCode == http.StatusUnauthorized && (*code == Unauthorized || *code == Expired)) ||
			(res.StatusCode == http.StatusForbidden && *code == Forbidden) {
			return PanelSubject{}, *code
		}
		return PanelSubject{}, PolicyDown
	}
	data := panelIdentityObject(out["data"], 4)
	var audience, gotTenant, gotEnvironment, employee string
	if res.StatusCode != http.StatusOK || *code != 0 || message != "success" || data == nil ||
		json.Unmarshal(data["audience"], &audience) != nil || json.Unmarshal(data["tenant_id"], &gotTenant) != nil ||
		json.Unmarshal(data["environment_ref"], &gotEnvironment) != nil || json.Unmarshal(data["employee_id"], &employee) != nil ||
		audience != Management || gotTenant != tenant || gotEnvironment != environment || !panelID(employee) {
		return PanelSubject{}, PolicyDown
	}
	return PanelSubject{Tenant: tenant, Environment: environment, Employee: employee}, nil
}

// Decode just one object level. Identity uses data:null for denials, while the
// catalog's ordinary request scanner deliberately disallows null anywhere.
func panelIdentityObject(raw []byte, count int) map[string]json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	out := make(map[string]json.RawMessage, count)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || out[key] != nil || len(out) >= count || d.Decode(&value) != nil {
			return nil
		}
		out[key] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(out) != count {
		return nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil
	}
	return out
}

type PanelScope struct{ Environment, Lane string }

type PanelQuery struct {
	PanelScope
	Kind, Status, Search, Project, AccessState, Compatibility string
	Runtime, Owner, Group, Origin, Cursor                     string
	Available                                                 *bool
	Limit                                                     int
}

// PanelAuthority returns fresh per-principal decisions and an already authorized
// page. It resolves the requested lane, checks per-object visibility and field
// permissions before filtering, and binds opaque cursors to the principal,
// conditions and snapshot waterline. It must never search raw discovery text.
// Management filter authorization is required even when no matches exist.
type PanelAuthority interface {
	AuthorizePanelFilters(context.Context, Principal, PanelQuery) error
	ListPanelResources(context.Context, Principal, PanelQuery) ([]PanelFact, *string, error)
	GetPanelResource(context.Context, Principal, PanelScope, string) (PanelFact, error)
}

type PanelFact struct {
	ID, Kind, Name, ReviewedSummary, Status string
	Discover                                bool
	// Consume is ALLOWED, REQUESTABLE, or DENIED; an unknown decision is not denial.
	Consume     string
	Actions     []string
	Management  *PanelManagement
	Publication *PanelPublication
}

type PanelManagement struct {
	Key, Owner, Group, Project, Origin, Risk, Revision string
}

// PanelPublication is a verified release projection. Empty Lane means no unique
// lane. A version or runtime reference may be supplied only after its own
// visibility decision. Live never means that the employee can consume it alone.
type PanelPublication struct {
	Environment, Lane, Compatibility, Version string
	RuntimeRefs                               []string
	Live, Blocked                             bool
}

type panelView struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Status        string   `json:"status"`
	Actions       []string `json:"allowed_actions"`
	Key           *string  `json:"key"`
	Owner         *string  `json:"owner_ref"`
	Group         *string  `json:"group_ref"`
	Project       *string  `json:"project_ref"`
	Origin        *string  `json:"origin_ref"`
	Risk          *string  `json:"risk_level"`
	ActiveVersion *string  `json:"active_version_id"`
	AccessState   string   `json:"access_state"`
	Compatibility string   `json:"compatibility"`
	RuntimeRefs   []string `json:"runtime_refs"`
}

type panelReader struct {
	authority    PanelAuthority
	confirmScope func(context.Context, Principal) error
}

func (p panelReader) confirm(ctx context.Context, actor Principal) error {
	if p.confirmScope == nil {
		return nil
	}
	return p.confirmScope(ctx, actor)
}

// NewPanelReadHandler has no implicit fallback to Catalog or to service-only
// authentication. Hosts must explicitly opt in on a private listener.
func NewPanelReadHandler(auth PanelAuthenticator, authority PanelAuthority) (http.Handler, error) {
	if auth == nil || authority == nil {
		return nil, errors.New("panel resource reads require actor authentication and a resource authority")
	}
	p := panelReader{authority: authority}
	// Managed Identity is the request's scope owner adapter. Keep the lower-level
	// constructor usable for component fixtures that do not have an online owner.
	if managed, ok := auth.(*PanelIdentity); ok {
		if managed == nil {
			return nil, errors.New("managed panel identity is required")
		}
		p.confirmScope = managed.confirmPanelScope
	}
	m := http.NewServeMux()
	m.HandleFunc("GET "+PanelResourcePath, secure(auth.Authenticate, Management, true, p.list))
	m.HandleFunc("GET "+PanelResourcePath+"/{resource_id}", secure(auth.Authenticate, Management, true, p.get))
	return catalogHTTP(m), nil
}

// RequirePanelClient must run at the mTLS termination point. Only the verified
// control-plane leaf is accepted; forwarding headers are not a peer identity.
func RequirePanelClient(h http.Handler, controlPin string) (http.Handler, error) {
	pin, err := hex.DecodeString(controlPin)
	if h == nil || err != nil || len(pin) != sha256.Size {
		return nil, errors.New("managed resource panel requires a SHA-256 client certificate pin")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.TLS.HandshakeComplete && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
			fingerprint := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
			if bytes.Equal(fingerprint[:], pin) {
				h.ServeHTTP(w, r)
				return
			}
		}
		fail(w, Forbidden)
	}), nil
}

var panelRef = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

func panelID(v string) bool                  { return v != "." && v != ".." && panelRef.MatchString(v) }
func oneOf(v string, options ...string) bool { return slices.Contains(options, v) }
func panelKind(v string) bool                { return specs[v] != nil || oneOf(v, "MODEL", "AGENT", "KNOWLEDGE_BASE") }
func panelCompatibility(v string) bool {
	return oneOf(v, "COMPATIBLE", "ADAPTER_REQUIRED", "INCOMPATIBLE", "UNKNOWN")
}

func panelScope(q url.Values, actor Principal) (PanelScope, error) {
	if !panelID(actor.Environment) {
		return PanelScope{}, Unauthorized
	}
	for _, k := range []string{"environment_ref", "lane_key"} {
		if q.Has(k) && !panelID(q.Get(k)) {
			return PanelScope{}, Invalid
		}
	}
	if q.Has("environment_ref") && q.Get("environment_ref") != actor.Environment {
		return PanelScope{}, Forbidden
	}
	return PanelScope{Environment: actor.Environment, Lane: q.Get("lane_key")}, nil
}

func parsePanelQuery(r *http.Request, p Principal) (PanelQuery, error) {
	q, err := query(r, "environment_ref", "lane_key", "kind", "status", "q", "project_ref", "available", "access_state", "compatibility", "runtime_ref", "owner_ref", "group_ref", "origin_ref", "cursor", "limit")
	if err != nil {
		return PanelQuery{}, err
	}
	scope, err := panelScope(q, p)
	if err != nil {
		return PanelQuery{}, err
	}
	f := PanelQuery{PanelScope: scope, Kind: q.Get("kind"), Status: q.Get("status"), Search: q.Get("q"), Project: q.Get("project_ref"), AccessState: q.Get("access_state"), Compatibility: q.Get("compatibility"), Runtime: q.Get("runtime_ref"), Owner: q.Get("owner_ref"), Group: q.Get("group_ref"), Origin: q.Get("origin_ref"), Cursor: q.Get("cursor"), Limit: 50}
	for _, k := range []string{"project_ref", "runtime_ref", "owner_ref", "group_ref", "origin_ref"} {
		if q.Has(k) && !panelID(q.Get(k)) {
			return PanelQuery{}, Invalid
		}
	}
	if (q.Has("kind") && !panelKind(f.Kind)) || (q.Has("status") && !oneOf(f.Status, "REGISTERED", "ARCHIVED")) ||
		(q.Has("access_state") && !oneOf(f.AccessState, "AVAILABLE", "REQUESTABLE", "BLOCKED", "NOT_AUTHORIZED")) ||
		(q.Has("compatibility") && !panelCompatibility(f.Compatibility)) ||
		(q.Has("q") && !validText(f.Search, 256)) || (q.Has("cursor") && !validText(f.Cursor, 2048)) {
		return PanelQuery{}, Invalid
	}
	if q.Has("available") {
		if !oneOf(q.Get("available"), "true", "false") {
			return PanelQuery{}, Invalid
		}
		v := q.Get("available") == "true"
		f.Available = &v
	}
	if q.Has("limit") {
		f.Limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || f.Limit < 1 || f.Limit > 100 {
			return PanelQuery{}, Invalid
		}
	}
	if p.Project != "" {
		if f.Project != "" && f.Project != p.Project {
			return PanelQuery{}, Forbidden
		}
		f.Project = p.Project
	}
	return f, nil
}

func panelSourceError(err error) Code {
	code := adapterCode(err, DependencyDown)
	switch code {
	case Invalid, Unauthorized, Expired, Forbidden, NotFound, PolicyDown, DependencyDown, Internal:
		return code
	default:
		return DependencyDown
	}
}

func (p panelReader) list(w http.ResponseWriter, r *http.Request, actor Principal) error {
	f, err := parsePanelQuery(r, actor)
	if err != nil {
		return err
	}
	managementFilter := managementPanelFilter(f)
	if managementFilter {
		if err = p.authority.AuthorizePanelFilters(r.Context(), actor, f); err != nil {
			return panelSourceError(err)
		}
	}
	facts, next, err := p.authority.ListPanelResources(r.Context(), actor, f)
	if err != nil {
		return panelSourceError(err)
	}
	if facts == nil || len(facts) > f.Limit || (next != nil && (!validText(*next, 2048) || *next == f.Cursor)) {
		return DependencyDown
	}
	items := make([]panelView, 0, len(facts))
	seen := make(map[string]bool, len(facts))
	for _, fact := range facts {
		view, _, err := projectPanel(f.PanelScope, fact, false)
		if err != nil || seen[view.ID] || (managementFilter && fact.Management == nil) || !matchesPanel(f, view) {
			return DependencyDown
		}
		seen[view.ID] = true
		items = append(items, view)
	}
	if err := p.confirm(r.Context(), actor); err != nil {
		return panelSourceError(err)
	}
	respond(w, 200, struct {
		Items []panelView `json:"items"`
		Next  *string     `json:"next_cursor"`
	}{items, next})
	return nil
}

func matchesPanel(f PanelQuery, v panelView) bool {
	if (f.Kind != "" && f.Kind != v.Kind) || (f.Status != "" && f.Status != v.Status) ||
		(f.AccessState != "" && f.AccessState != v.AccessState) || (f.Compatibility != "" && f.Compatibility != v.Compatibility) ||
		(f.Available != nil && *f.Available != (v.AccessState == "AVAILABLE")) ||
		(f.Runtime != "" && !slices.Contains(v.RuntimeRefs, f.Runtime)) {
		return false
	}
	for _, field := range []struct {
		want string
		got  *string
	}{{f.Owner, v.Owner}, {f.Group, v.Group}, {f.Origin, v.Origin}} {
		if field.want != "" && (field.got == nil || *field.got != field.want) {
			return false
		}
	}
	return true
}

func (p panelReader) get(w http.ResponseWriter, r *http.Request, actor Principal) error {
	q, err := query(r, "environment_ref", "lane_key")
	if err != nil {
		return err
	}
	scope, err := panelScope(q, actor)
	if err != nil {
		return err
	}
	id := r.PathValue("resource_id")
	if !panelID(id) {
		return Invalid
	}
	fact, err := p.authority.GetPanelResource(r.Context(), actor, scope, id)
	if err != nil {
		return panelSourceError(err)
	}
	if !fact.Discover {
		return NotFound
	}
	if fact.ID != id {
		return DependencyDown
	}
	view, revision, err := projectPanel(scope, fact, true)
	if err != nil {
		return err
	}
	if err := p.confirm(r.Context(), actor); err != nil {
		return panelSourceError(err)
	}
	if revision != "" {
		w.Header().Set("X-Governance-Revision", revision)
	}
	respond(w, 200, view)
	return nil
}

func projectPanel(scope PanelScope, f PanelFact, detail bool) (panelView, string, error) {
	if !f.Discover {
		return panelView{}, "", NotFound
	}
	if !panelID(f.ID) || !panelKind(f.Kind) || !validText(f.Name, 256) || !validText(f.ReviewedSummary, 4096) ||
		!oneOf(f.Status, "REGISTERED", "ARCHIVED") || !validPanelRefs(f.Actions) || f.Actions == nil {
		return panelView{}, "", DependencyDown
	}
	v := panelView{ID: f.ID, Kind: f.Kind, Name: f.Name, Description: f.ReviewedSummary, Status: f.Status, Actions: f.Actions, Compatibility: "UNKNOWN", RuntimeRefs: []string{}}
	switch f.Consume {
	case "ALLOWED":
		v.AccessState = "BLOCKED"
	case "REQUESTABLE":
		v.AccessState = "REQUESTABLE"
	case "DENIED":
		v.AccessState = "NOT_AUTHORIZED"
	default:
		return panelView{}, "", PolicyDown
	}
	var revision string
	mutable := slices.Contains(f.Actions, "resource.edit") || slices.Contains(f.Actions, "resource.transfer")
	if f.Management == nil && mutable {
		return panelView{}, "", PolicyDown
	}
	if m := f.Management; m != nil {
		if !oneOf(m.Risk, "", "LOW", "MEDIUM", "HIGH") {
			return panelView{}, "", DependencyDown
		}
		for _, field := range []struct {
			value string
			dest  **string
		}{{m.Key, &v.Key}, {m.Owner, &v.Owner}, {m.Group, &v.Group}, {m.Project, &v.Project}, {m.Origin, &v.Origin}} {
			if field.value != "" {
				if !panelID(field.value) {
					return panelView{}, "", DependencyDown
				}
				*field.dest = nullablePanelString(field.value)
			}
		}
		v.Risk = nullablePanelString(m.Risk)
		if detail && mutable {
			if !panelID(m.Revision) {
				return panelView{}, "", DependencyDown
			}
			revision = m.Revision
		}
	}
	// Discovery-only rows never carry release, routing or management metadata.
	if f.Consume != "ALLOWED" && f.Management == nil {
		return v, revision, nil
	}
	b := f.Publication
	if b == nil || b.Environment != scope.Environment || (b.Lane != "" && (!panelID(b.Lane) || (scope.Lane != "" && scope.Lane != b.Lane))) ||
		!panelCompatibility(b.Compatibility) || !validPanelRefs(b.RuntimeRefs) || (b.Version != "" && !panelID(b.Version)) {
		return panelView{}, "", DependencyDown
	}
	if b.Lane == "" {
		if b.Live || b.Version != "" || len(b.RuntimeRefs) != 0 || b.Compatibility != "UNKNOWN" {
			return panelView{}, "", DependencyDown
		}
		return v, revision, nil
	}
	v.Compatibility = b.Compatibility
	if b.Live && f.Status == "REGISTERED" {
		v.ActiveVersion = nullablePanelString(b.Version)
		if b.RuntimeRefs != nil {
			v.RuntimeRefs = b.RuntimeRefs
		}
		if f.Consume == "ALLOWED" && !b.Blocked && b.Compatibility == "COMPATIBLE" {
			v.AccessState = "AVAILABLE"
		}
	}
	return v, revision, nil
}

func validPanelRefs(refs []string) bool {
	if len(refs) > 100 {
		return false
	}
	seen := make(map[string]bool, len(refs))
	for _, v := range refs {
		if !panelID(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func nullablePanelString(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}
