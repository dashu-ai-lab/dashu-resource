package resourcecatalog

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var panelActor = Principal{Tenant: "tenant", Environment: "test", Client: "control", Subject: "employee", ScopeRevision: "rev-1"}

type panelFixture struct {
	fact                              PanelFact
	page                              []PanelFact
	next                              *string
	readErr, filterErr                error
	authCalls, filterCalls, readCalls int
	lastQuery                         PanelQuery
	actor                             *Principal
}

func (f *panelFixture) expectedActor() Principal {
	if f.actor != nil {
		return *f.actor
	}
	return panelActor
}

func (f *panelFixture) Authenticate(_ context.Context, c Credentials) (Principal, error) {
	f.authCalls++
	if c != (Credentials{Bearer: "service", Delegation: "employee-token", Audience: Management}) {
		return Principal{}, Unauthorized
	}
	return panelActor, nil
}
func (f *panelFixture) AuthorizePanelFilters(_ context.Context, p Principal, _ PanelQuery) error {
	f.filterCalls++
	if p != f.expectedActor() {
		return Forbidden
	}
	return f.filterErr
}
func (f *panelFixture) ListPanelResources(_ context.Context, p Principal, q PanelQuery) ([]PanelFact, *string, error) {
	f.readCalls++
	f.lastQuery = q
	if p != f.expectedActor() {
		return nil, nil, Forbidden
	}
	return f.page, f.next, f.readErr
}
func (f *panelFixture) GetPanelResource(_ context.Context, p Principal, _ PanelScope, _ string) (PanelFact, error) {
	f.readCalls++
	if p != f.expectedActor() {
		return PanelFact{}, Forbidden
	}
	return f.fact, f.readErr
}

func panelCall(t *testing.T, h http.Handler, method, suffix string, delegated bool, status, code int) (*httptest.ResponseRecorder, any) {
	t.Helper()
	r := httptest.NewRequest(method, PanelResourcePath+suffix, nil)
	r.Header.Set("Authorization", "Bearer service")
	if delegated {
		r.Header.Set("X-Task-Delegation", "employee-token")
	}
	return panelServe(t, h, r, status, code)
}

func panelServe(t *testing.T, h http.Handler, r *http.Request, status, code int) (*httptest.ResponseRecorder, any) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected response %d %s", w.Code, w.Body)
	}
	if status == 405 {
		if w.Body.Len() != 0 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Fatal(w.Header(), w.Body)
		}
		return w, nil
	}
	var e struct {
		Code int
		Data any
	}
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Code != code || (code != 0 && e.Data != nil) {
		t.Fatal(w.Body, err)
	}
	return w, e.Data
}

func discoveredFact() PanelFact {
	return PanelFact{ID: "r1", Kind: "SKILL", Name: "name", ReviewedSummary: "reviewed summary", Status: "REGISTERED", Discover: true, Consume: "REQUESTABLE", Actions: []string{"resource.access.request"}}
}

func TestPanelReadProjection(t *testing.T) {
	f := &panelFixture{fact: discoveredFact()}
	// A discovery-only response must not copy publication fields from the source.
	f.fact.Publication = &PanelPublication{Environment: "test", Lane: "lane-1", Version: "v1", RuntimeRefs: []string{"runtime-1"}, Live: true, Compatibility: "COMPATIBLE"}
	h, err := NewPanelReadHandler(f, f)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := panelCall(t, h, "GET", "/r1", false, 401, 401001)
	if w.Header().Get("WWW-Authenticate") != "Bearer" || f.authCalls != 0 || f.readCalls != 0 {
		t.Fatal("service-only request was not stopped")
	}
	panelCall(t, h, "POST", "", true, 405, 0)
	panelCall(t, h, "GET", "/r1?environment_ref=other", true, 403, 403001)
	if f.readCalls != 0 {
		t.Fatal("untrusted environment reached source")
	}
	w, raw := panelCall(t, h, "GET", "/r1", true, 200, 0)
	v := raw.(map[string]any)
	for _, k := range []string{"key", "owner_ref", "group_ref", "project_ref", "origin_ref", "risk_level", "active_version_id"} {
		if value, present := v[k]; !present || value != nil {
			t.Fatal("discovery field is not null", k, value)
		}
	}
	if len(v) != 16 || v["description"] != "reviewed summary" || v["access_state"] != "REQUESTABLE" || v["compatibility"] != "UNKNOWN" || len(v["runtime_refs"].([]any)) != 0 || w.Header().Get("X-Governance-Revision") != "" {
		t.Fatal(v, w.Header())
	}
	f.fact.Management = &PanelManagement{Owner: "owner-1", Risk: "LOW", Revision: "gov-1"}
	f.fact.Actions = []string{"resource.read", "resource.edit"}
	f.fact.Consume = "ALLOWED"
	w, raw = panelCall(t, h, "GET", "/r1?lane_key=lane-1", true, 200, 0)
	v = raw.(map[string]any)
	if v["access_state"] != "AVAILABLE" || v["active_version_id"] != "v1" || v["owner_ref"] != "owner-1" || w.Header().Get("X-Governance-Revision") != "gov-1" {
		t.Fatal(v, w.Header())
	}
	panelCall(t, h, "GET", "/r1?lane_key=other", true, 503, 503003)
	f.fact.Publication = &PanelPublication{Environment: "test", Compatibility: "UNKNOWN"}
	_, raw = panelCall(t, h, "GET", "/r1", true, 200, 0)
	if v = raw.(map[string]any); v["access_state"] != "BLOCKED" || v["active_version_id"] != nil {
		t.Fatal(v)
	}
	f.fact.Publication = nil
	panelCall(t, h, "GET", "/r1", true, 503, 503003)
	f.fact.Consume = ""
	panelCall(t, h, "GET", "/r1", true, 503, 503002)
	f.fact = PanelFact{}
	panelCall(t, h, "GET", "/r1", true, 404, 404001)
}

type panelSourcesFixture struct {
	*panelFixture
	ids         []string
	rows        map[string]PanelCatalogRecord
	decisions   map[string]PanelDecision
	releases    map[string]PanelReleaseFact
	releaseRefs []PanelReadRef
}

func (f *panelSourcesFixture) SearchPanelIDs(context.Context, Principal, PanelQuery) ([]string, *string, error) {
	return f.ids, f.next, nil
}
func (f *panelSourcesFixture) ReadPanelCatalog(_ context.Context, _ Principal, ids []string) (map[string]PanelCatalogRecord, error) {
	out := make(map[string]PanelCatalogRecord, len(ids))
	for _, id := range ids {
		if row, ok := f.rows[id]; ok {
			out[id] = row
		}
	}
	return out, nil
}
func (f *panelSourcesFixture) DecidePanelAccess(_ context.Context, _ Principal, _ PanelScope, rows []PanelCatalogRecord) (map[string]PanelDecision, error) {
	out := make(map[string]PanelDecision, len(rows))
	for _, row := range rows {
		if decision, ok := f.decisions[row.Ref.ID]; ok {
			out[row.Ref.ID] = decision
		}
	}
	return out, nil
}
func (f *panelSourcesFixture) ReadPanelReleases(_ context.Context, _ Principal, _ PanelScope, refs []PanelReadRef) (map[string]PanelReleaseFact, error) {
	f.releaseRefs = append(f.releaseRefs, refs...)
	return f.releases, nil
}

func panelTestSources() *panelSourcesFixture {
	ref := PanelReadRef{ID: "r1", Revision: "record-1"}
	return &panelSourcesFixture{
		panelFixture: &panelFixture{next: nullablePanelString("p+2"), filterErr: Forbidden},
		ids:          []string{ref.ID},
		rows: map[string]PanelCatalogRecord{ref.ID: {Ref: ref, Tenant: panelActor.Tenant, Environment: panelActor.Environment,
			Kind: "SKILL", Name: "name", ReviewedSummary: "reviewed summary", Status: "REGISTERED",
			Management: PanelManagement{Owner: "owner-1", Key: "private-key-ref", Revision: "governance-1"}}},
		decisions: map[string]PanelDecision{ref.ID: {Ref: ref, ScopeRevision: panelActor.ScopeRevision, Discover: true,
			Consume: "REQUESTABLE", Actions: []string{"resource.access.request"}}},
	}
}

func TestPanelAuthorityPinsCurrentFacts(t *testing.T) {
	f := panelTestSources()
	a, err := NewPanelAuthority(f, f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPanelAuthority(f, f, f, nil); err == nil {
		t.Fatal("accepted missing release dependency")
	}
	ctx := context.Background()
	scope := PanelScope{Environment: panelActor.Environment, Lane: "lane-1"}
	q := PanelQuery{PanelScope: scope, Limit: 1}
	facts, next, err := a.ListPanelResources(ctx, panelActor, q)
	if err != nil || next == nil || *next != "p+2" || len(facts) != 1 || facts[0].Management != nil || len(f.releaseRefs) != 0 {
		t.Fatal(facts, next, err, f.releaseRefs)
	}
	row := f.rows["r1"]
	d := f.decisions["r1"]
	d.Ref.Revision = "stale"
	f.decisions["r1"] = d
	if page, cursor, err := a.ListPanelResources(ctx, panelActor, q); err != PolicyDown || page != nil || cursor != nil {
		t.Fatal("stale authorization returned a page", page, cursor, err)
	}
	d.Ref = row.Ref
	d.Discover = false
	f.decisions["r1"] = d
	if _, err := a.GetPanelResource(ctx, panelActor, scope, "r1"); err != NotFound {
		t.Fatal("revoked resource remains visible", err)
	}
	if _, _, err := a.ListPanelResources(ctx, panelActor, q); err != PolicyDown || len(f.releaseRefs) != 0 {
		t.Fatal("stale search did not fail closed", err, f.releaseRefs)
	}
	d.Discover, d.Manage, d.Consume = true, true, "ALLOWED"
	d.Actions, d.ManagementFields = []string{"resource.edit"}, []string{"owner_ref"}
	f.decisions["r1"] = d
	pub := PanelReleaseFact{Ref: row.Ref, ScopeRevision: panelActor.ScopeRevision, Publication: PanelPublication{
		Environment: panelActor.Environment, Lane: "lane-1", Version: "v1", Compatibility: "COMPATIBLE", Live: true}}
	f.releases = map[string]PanelReleaseFact{"r1": pub}
	fact, err := a.GetPanelResource(ctx, panelActor, scope, "r1")
	if err != nil || len(f.releaseRefs) != 1 || f.releaseRefs[0] != row.Ref || fact.Management == nil || fact.Management.Owner != "owner-1" ||
		fact.Management.Key != "" || fact.Management.Revision != "governance-1" || fact.Publication == nil || fact.Publication.Version != "v1" {
		t.Fatal(fact, err, f.releaseRefs)
	}
	pub.Ref.Revision = "different-record"
	f.releases["r1"] = pub
	if _, err := a.GetPanelResource(ctx, panelActor, scope, "r1"); err != DependencyDown {
		t.Fatal("wrong release record accepted", err)
	}
	pub.Ref = row.Ref
	pub.Publication.Lane = "lane-2"
	f.releases["r1"] = pub
	if _, err := a.GetPanelResource(ctx, panelActor, scope, "r1"); err != DependencyDown {
		t.Fatal("wrong release lane accepted", err)
	}
	row.Tenant = "another-tenant"
	f.rows["r1"] = row
	if _, _, err := a.ListPanelResources(ctx, panelActor, q); err != DependencyDown {
		t.Fatal("wrong tenant catalog record accepted", err)
	}
}

// Opt in because this runs the control-plane adapter in another Go module.
type panelScopeFunc func(context.Context, PanelSubject) (PanelAuthorizedScope, error)

func (f panelScopeFunc) ResolvePanelScope(ctx context.Context, s PanelSubject) (PanelAuthorizedScope, error) {
	return f(ctx, s)
}

var panelFixtureBearer = strings.Repeat("b", 43)

const panelIdentitySuccess = `{"code":0,"message":"success","data":{"employee_id":"employee","tenant_id":"tenant","environment_ref":"test","audience":"resource-catalog-management"}}`

func testPanelClientPair(t *testing.T, serial int64) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// The transport is real mTLS; only the Identity business response is a fixture.
func panelIdentityFixture(t *testing.T, scopes PanelScopeAuthority, reply http.HandlerFunc) (*PanelIdentity, PanelIdentityConfig) {
	t.Helper()
	pair := testPanelClientPair(t, 17)
	pool := x509.NewCertPool()
	pool.AddCert(pair.Leaf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if r.Method != http.MethodPost || r.URL.RequestURI() != panelIdentityPath || r.TLS == nil || len(r.TLS.VerifiedChains) != 1 ||
			!r.TLS.VerifiedChains[0][0].Equal(pair.Leaf) || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 3 || in["audience"] != Management ||
			in["service_token"] != panelFixtureBearer || in["delegation"] != "employee-token" {
			t.Error("wrong Identity endpoint, peer, audience or request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		reply(w, r)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg := PanelIdentityConfig{Origin: srv.URL, Tenant: "tenant", Environment: "test",
		CA:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		Certificate: pair}
	p, err := NewPanelIdentity(cfg, scopes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.CloseIdleConnections)
	return p, cfg
}

func onlinePanelRequest(suffix string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, PanelResourcePath+suffix, nil)
	r.Header.Set("Authorization", "Bearer "+panelFixtureBearer)
	r.Header.Set("X-Task-Delegation", "employee-token")
	return r
}

func TestPanelIdentityVerifiesBeforeReadingCatalog(t *testing.T) {
	var identityCalls, mode atomic.Int32
	var scopeCalls int
	var scopeErr error
	revision := "rev-1"
	scopes := panelScopeFunc(func(_ context.Context, s PanelSubject) (PanelAuthorizedScope, error) {
		scopeCalls++
		if s != (PanelSubject{"tenant", "test", "employee"}) {
			t.Fatal("scope authority received unverified identity")
		}
		return PanelAuthorizedScope{Subject: s, Revision: revision}, scopeErr
	})
	auth, cfg := panelIdentityFixture(t, scopes, func(w http.ResponseWriter, _ *http.Request) {
		identityCalls.Add(1)
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":403001,"message":"denied","data":null}`))
		case 2:
			_, _ = w.Write([]byte(strings.Replace(panelIdentitySuccess, `"tenant_id":"tenant"`, `"tenant_id":"other"`, 1)))
		case 3:
			_, _ = w.Write([]byte(strings.Replace(panelIdentitySuccess, `"employee_id":"employee"`, `"employee_id":"other","employee_id":"employee"`, 1)))
		case 4:
			w.Header().Set("Cache-Control", "public")
			_, _ = w.Write([]byte(panelIdentitySuccess))
		case 5:
			w.Header().Set("Location", panelIdentityPath)
			w.WriteHeader(http.StatusTemporaryRedirect)
		case 6:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":401002,"message":"expired","data":null}`))
		default:
			_, _ = w.Write([]byte(panelIdentitySuccess))
		}
	})
	if _, err := NewPanelIdentity(cfg, nil); err == nil {
		t.Fatal("accepted missing scope authority")
	}
	invalid := cfg
	invalid.Certificate = tls.Certificate{}
	if _, err := NewPanelIdentity(invalid, scopes); err == nil {
		t.Fatal("accepted missing client certificate")
	}
	actor := panelActor
	actor.Client = "control-plane-api"
	f := &panelFixture{fact: discoveredFact(), actor: &actor}
	h, err := NewPanelReadHandler(auth, f)
	if err != nil {
		t.Fatal(err)
	}
	call := func(status, code int) {
		t.Helper()
		panelServe(t, h, onlinePanelRequest("/"+f.fact.ID), status, code)
	}
	bad := onlinePanelRequest("/" + f.fact.ID)
	bad.Header.Del("X-Task-Delegation")
	panelServe(t, h, bad, 401, 401001)
	if _, err := auth.Authenticate(context.Background(), Credentials{panelFixtureBearer, "employee-token", "taskBff"}); !errors.Is(err, Unauthorized) || identityCalls.Load() != 0 {
		t.Fatal("invalid input reached Identity")
	}
	call(200, 0)
	revision = "rev-2"
	p, err := auth.Authenticate(context.Background(), Credentials{panelFixtureBearer, "employee-token", Management})
	if err != nil || p.ScopeRevision != revision || p.Client != "control-plane-api" {
		t.Fatal(p, err)
	}
	scopeErr = Forbidden
	call(403, 403001)
	scopeErr = nil
	revision = ""
	call(503, 503002)
	mode.Store(1)
	call(403, 403001)
	for _, v := range []int32{2, 3, 4, 5} {
		mode.Store(v)
		call(503, 503002)
	}
	mode.Store(6)
	call(401, 401002)
	if identityCalls.Load() != 10 || scopeCalls != 5 || f.readCalls != 1 {
		t.Fatal("verification was cached or an unverified scope reached a catalog read", identityCalls.Load(), scopeCalls, f.readCalls)
	}
}

func TestManagedPanelDoesNotReturnProjectionAfterScopeChange(t *testing.T) {
	actor := panelActor
	actor.Client = "control-plane-api"
	fact := discoveredFact()
	cursor := "opaque-next-page"
	for _, suffix := range []string{"?cursor=opaque-current-page", "/" + fact.ID} {
		for _, tc := range []struct {
			name, project, revision string
			err                     error
			status, code            int
		}{
			{"unchanged", "", "rev-1", nil, 200, 0},
			{"revision changed", "", "rev-2", nil, 503, 503002},
			{"project changed", "different-project", "rev-1", nil, 503, 503002},
			{"revoked", "", "", Forbidden, 403, 403001},
			{"owner unavailable", "", "", errors.New("private authority error"), 503, 503002},
		} {
			t.Run(suffix+"/"+tc.name, func(t *testing.T) {
				f := &panelFixture{actor: &actor, fact: fact, page: []PanelFact{fact}, next: &cursor}
				var scopeCalls int
				var identityCalls atomic.Int32
				scopes := panelScopeFunc(func(_ context.Context, s PanelSubject) (PanelAuthorizedScope, error) {
					scopeCalls++
					if s != (PanelSubject{actor.Tenant, actor.Environment, actor.Subject}) {
						t.Fatal("scope principal changed")
					}
					if f.readCalls == 0 {
						return PanelAuthorizedScope{Subject: s, Revision: actor.ScopeRevision}, nil
					}
					return PanelAuthorizedScope{Subject: s, Project: tc.project, Revision: tc.revision}, tc.err
				})
				auth, _ := panelIdentityFixture(t, scopes, func(w http.ResponseWriter, _ *http.Request) {
					identityCalls.Add(1)
					_, _ = w.Write([]byte(panelIdentitySuccess))
				})
				h, err := NewPanelReadHandler(auth, f)
				if err != nil {
					t.Fatal(err)
				}
				w, data := panelServe(t, h, onlinePanelRequest(suffix), tc.status, tc.code)
				if scopeCalls != 2 || f.readCalls != 1 || identityCalls.Load() != 1 {
					t.Fatalf("unexpected retries: scope=%d read=%d identity=%d", scopeCalls, f.readCalls, identityCalls.Load())
				}
				if tc.code != 0 && (data != nil || w.Header().Get("X-Governance-Revision") != "" || strings.Contains(w.Body.String(), cursor) || strings.Contains(w.Body.String(), "private authority error")) {
					t.Fatal("failed response disclosed stale data, headers or authority diagnostics")
				}
				if tc.code == 0 && strings.HasPrefix(suffix, "?") && data.(map[string]any)["next_cursor"] != cursor {
					t.Fatal("stable scope lost the next cursor")
				}
			})
		}
	}
}

func TestPanelResourceControlWire(t *testing.T) {
	if os.Getenv("PANEL_TEST_CONTROL_WIRE") != "1" {
		t.Skip("set PANEL_TEST_CONTROL_WIRE=1 to exercise both Go modules")
	}
	f := panelTestSources()
	authority, err := NewPanelAuthority(f, f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewPanelReadHandler(f, authority)
	if err != nil {
		t.Fatal(err)
	}
	control := testPanelClientPair(t, 18)
	other := testPanelClientPair(t, 19)
	pin := sha256.Sum256(control.Leaf.Raw)
	h, err = RequirePanelClient(h, hex.EncodeToString(pin[:]))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex // The mutable fixture counts requests, not a production adapter.
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	clients := x509.NewCertPool()
	clients.AddCert(control.Leaf)
	clients.AddCert(other.Leaf)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clients}
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	for _, peers := range [][]tls.Certificate{nil, {other}} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: peers}}
		defer transport.CloseIdleConnections()
		r, err := http.NewRequest(http.MethodGet, s.URL+PanelResourcePath, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer service")
		r.Header.Set("X-Task-Delegation", "employee-token")
		r.Header.Set("X-Forwarded-Client-Cert", hex.EncodeToString(pin[:]))
		res, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		mu.Lock()
		authCalls := f.authCalls
		mu.Unlock()
		if res.StatusCode != http.StatusForbidden || authCalls != 0 {
			t.Fatal("untrusted transport reached delegated authentication")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-v", "-run", "^TestResourceReadAgainstGovernanceFixture$", "./internal/infrastructure/integration/httpclient")
	cmd.Dir = "../../../../access/dashu-control-plane"
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "GOPATH", "GOCACHE", "GOMODCACHE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(control.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	// This generated key is scoped to the test listener and passed only to its test subprocess.
	cmd.Env = append(cmd.Env, "PANEL_WIRE_URL="+s.URL, "PANEL_WIRE_CERT="+base64.StdEncoding.EncodeToString(s.Certificate().Raw),
		"PANEL_WIRE_CLIENT_CERT="+base64.StdEncoding.EncodeToString(control.Leaf.Raw),
		"PANEL_WIRE_CLIENT_KEY="+base64.StdEncoding.EncodeToString(keyDER))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("control-plane subprocess: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func TestPanelReadListGatesFiltersAndPagination(t *testing.T) {
	fact := discoveredFact()
	f := &panelFixture{page: []PanelFact{fact}, filterErr: Forbidden, next: nullablePanelString("p+2")}
	h, err := NewPanelReadHandler(f, f)
	if err != nil {
		t.Fatal(err)
	}
	panelCall(t, h, "GET", "?owner_ref=owner", true, 403, 403001)
	if f.filterCalls != 1 || f.readCalls != 0 {
		t.Fatal("management filter reached data source")
	}
	for _, q := range []string{"?limit=101", "?available=1", "?lane_key=", "?kind=WORKER", "?cursor=a&cursor=b"} {
		panelCall(t, h, "GET", q, true, 400, 400003)
	}
	if f.readCalls != 0 {
		t.Fatal("malformed filter reached data source")
	}
	_, raw := panelCall(t, h, "GET", "?kind=SKILL&access_state=REQUESTABLE&compatibility=UNKNOWN&available=false&limit=1&lane_key=lane-1&cursor=p%2B1", true, 200, 0)
	page := raw.(map[string]any)
	if page["next_cursor"] != "p+2" || len(page["items"].([]any)) != 1 || f.lastQuery.Cursor != "p+1" || f.lastQuery.Lane != "lane-1" || f.lastQuery.Environment != "test" {
		t.Fatal(page, f.lastQuery)
	}
	panelCall(t, h, "GET", "?cursor=p%2B2", true, 503, 503003)
	panelCall(t, h, "GET", "?available=true", true, 503, 503003)
	f.filterErr = nil
	panelCall(t, h, "GET", "?status=REGISTERED", true, 503, 503003)
	f.next = nil
	f.page = []PanelFact{}
	_, raw = panelCall(t, h, "GET", "", true, 200, 0)
	if page = raw.(map[string]any); page["next_cursor"] != nil || len(page["items"].([]any)) != 0 {
		t.Fatal(page)
	}
	f.page = nil
	panelCall(t, h, "GET", "", true, 503, 503003)
	f.readErr = errors.New("source unavailable")
	panelCall(t, h, "GET", "", true, 503, 503003)
	if _, err := NewPanelReadHandler(f, nil); err == nil {
		t.Fatal("missing authority accepted")
	}
}
