package resourcecatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const codeBody = `{"kind":"CODE","name":"Orders","description":"Query module","owner_ref":"team-a","spec":{"code_path":"orders/query"}}`

var sampleDigest = "sha256:" + strings.Repeat("a", 64)

type testAdapters struct {
	deny                                        map[string]bool
	denySubject, denyResource, classify, digest string
	policyErr, sourceErr, bindingErr            error
	bindings                                    []ActiveBinding
	revision                                    string
}

func (a *testAdapters) Authenticate(_ context.Context, in Credentials) (Principal, error) {
	p := Principal{"tenant-a", "test", "client-a", "alice", "project-a", "policy-scope-a"}
	switch in.Bearer {
	case "manage":
		if in.Audience != Management {
			return Principal{}, Unauthorized
		}
	case "runtime":
		if in.Audience != Runtime {
			return Principal{}, Unauthorized
		}
	case "other-env":
		if in.Audience != Management {
			return Principal{}, Unauthorized
		}
		p.Environment = "prod"
	case "other-tenant":
		if in.Audience != Management {
			return Principal{}, Unauthorized
		}
		p.Tenant = "tenant-b"
	case "bob":
		if in.Audience != Management {
			return Principal{}, Unauthorized
		}
		p.Subject = "bob"
	case "bad-principal":
		p.ScopeRevision = ""
	case "expired":
		return Principal{}, Expired
	default:
		return Principal{}, Unauthorized
	}
	if in.Delegation != "" && in.Delegation != "test-delegation" {
		return Principal{}, Unauthorized
	}
	return p, nil
}

func (a *testAdapters) Authorize(_ context.Context, p Principal, in Access) (bool, error) {
	if a.policyErr != nil {
		return false, a.policyErr
	}
	return !a.deny[in.Action] && (a.denySubject == "" || p.Subject != a.denySubject || in.Action != "resource.read") && (a.denyResource == "" || a.denyResource != in.ResourceID || in.Action != "resource.reference"), nil
}
func (a *testAdapters) Classify(context.Context, Principal, Registration) (string, error) {
	return a.classify, a.sourceErr
}
func (a *testAdapters) Resolve(context.Context, Principal, Resource, string) (Source, error) {
	return Source{a.digest, a.classify}, a.sourceErr
}
func (a *testAdapters) Snapshot(_ context.Context, _ Principal, engine, project string) ([]ActiveBinding, string, error) {
	if project != "project-a" {
		return nil, "", Forbidden
	}
	if engine == "DIFY" {
		return nil, a.revision, a.bindingErr
	}
	return a.bindings, a.revision, a.bindingErr
}

type fixture struct {
	handler  http.Handler
	adapters *testAdapters
}

func setup(t *testing.T) fixture {
	t.Helper()
	a := &testAdapters{deny: map[string]bool{}, classify: "PUBLIC", digest: sampleDigest, revision: "policy-1"}
	c, err := New(a, a, a)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{c.Handler(), a}
}
func (f fixture) call(method, path, token, key, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Request-ID", "case-01")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}
func result[T any](t *testing.T, w *httptest.ResponseRecorder, status int, code Code) T {
	t.Helper()
	var out T
	if w.Code != status || w.Header().Get("X-Request-ID") != "case-01" {
		t.Fatalf("want HTTP %d with request ID; got %d %v: %s", status, w.Code, w.Header(), w.Body)
	}
	if status == 304 {
		if w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
			t.Fatalf("304 must have no body or JSON content type: %v %s", w.Header(), w.Body)
		}
		return out
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Fatal(w.Header())
	}
	var envelope struct {
		Code    *Code           `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Code == nil || *envelope.Code != code || envelope.Message == "" {
		t.Fatalf("want code %d in JSON envelope: %s (%v)", code, w.Body, err)
	}
	if code != 0 {
		if int(code)/1000 != status || string(envelope.Data) != "null" {
			t.Fatalf("error contract: %s", w.Body)
		}
		return out
	}
	if envelope.Message != "success" || len(envelope.Data) == 0 || envelope.Data[0] != '{' {
		t.Fatalf("success contract: %s", w.Body)
	}
	if err := json.Unmarshal(envelope.Data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func failure(t *testing.T, w *httptest.ResponseRecorder, code Code) {
	t.Helper()
	result[any](t, w, int(code)/1000, code)
}
func TestAuthenticationRejectionsAlwaysChallenge(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		token   string
		headers []string
		code    Code
	}{
		{"", nil, Unauthorized},
		{"expired", nil, Expired},
		{"bad-principal", nil, Unauthorized},
		{"manage", []string{"X-Task-Delegation", ""}, Unauthorized},
		{"manage", []string{"X-Task-Delegation", "test-delegation", "X-Task-Delegation", "test-delegation"}, Unauthorized},
	} {
		w := f.call("GET", base, tc.token, "", "", tc.headers...)
		failure(t, w, tc.code)
		if w.Header().Get("WWW-Authenticate") != "Bearer" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("missing challenge or cache control: %v", w.Header())
		}
	}
}

func (f fixture) register(t *testing.T, key string) Resource {
	t.Helper()
	return result[Resource](t, f.call("POST", base, "manage", key, codeBody), 201, 0)
}
func versionPath(v Version) string { return base + "/" + v.ResourceID + "/versions/" + v.ID }
func (f fixture) draft(t *testing.T, r Resource, key string, deps ...Reference) Version {
	t.Helper()
	body := `{"source_ref":"source-a"}`
	if len(deps) > 0 {
		b, err := json.Marshal(versionInput{"source-a", deps})
		if err != nil {
			t.Fatal(err)
		}
		body = string(b)
	}
	w := f.call("POST", base+"/"+r.ID+"/versions", "manage", key, body)
	v := result[Version](t, w, 201, 0)
	if v.Status != "DRAFT" || v.Dependencies == nil || v.Digest != f.adapters.digest || w.Header().Get("ETag") != v.ETag || w.Header().Get("Location") != versionPath(v) {
		t.Fatalf("draft: %+v %v", v, w.Header())
	}
	return v
}
func (f fixture) seal(v Version, key, tag, digest string) *httptest.ResponseRecorder {
	return f.call("POST", versionPath(v)+"/seal", "manage", key, fmt.Sprintf(`{"expected_digest":%q}`, digest), "If-Match", tag)
}

type page struct {
	Items []Resource `json:"items"`
	Next  *string    `json:"next_cursor"`
}
type snapshot struct {
	Items    []runtimeItem `json:"items"`
	Revision string        `json:"policy_revision"`
}

func TestCatalogLifecycle(t *testing.T) {
	f := setup(t)
	w := f.call("POST", base, "manage", "register", codeBody)
	r := result[Resource](t, w, 201, 0)
	loc := w.Header().Get("Location")
	if r.ID == "" || loc != base+"/"+r.ID || r.Visibility != "PRIVATE" || r.DataClass != "INTERNAL" || r.UpdatedAt.IsZero() || r.UpdatedAt.Location() != time.UTC {
		t.Fatalf("registration: %+v (%s)", r, loc)
	}
	detail := result[Resource](t, f.call("GET", loc, "manage", "", ""), 200, 0)
	if detail.ID != r.ID || detail.Kind != "CODE" {
		t.Fatalf("detail: %+v", detail)
	}
	replay := result[Resource](t, f.call("POST", base, "manage", "register", codeBody), 201, 0)
	if replay.ID != r.ID || !replay.UpdatedAt.Equal(r.UpdatedAt) {
		t.Fatalf("replay: %+v", replay)
	}
	failure(t, f.call("POST", base, "manage", "register", strings.Replace(codeBody, "Orders", "Other", 1)), ReplayClash)
	v := f.draft(t, r, "draft")
	if stored := result[Version](t, f.call("GET", versionPath(v), "manage", "", ""), 200, 0); stored.ID != v.ID || stored.ETag != v.ETag {
		t.Fatalf("version location: %+v", stored)
	}
	dv := f.draft(t, r, "draft")
	if dv.ID != v.ID {
		t.Fatal("draft replay created a new version")
	}
	depURL := "/internal/v1/versions/" + v.ID + "/dependencies"
	failure(t, f.call("GET", depURL, "manage", "", ""), Conflict)
	failure(t, f.seal(v, "stale", `"wrong"`, v.Digest), StaleETag)
	failure(t, f.seal(v, "digest", v.ETag, "sha256:"+strings.Repeat("b", 64)), Conflict)
	sealed := result[Version](t, f.seal(v, "seal", v.ETag, v.Digest), 200, 0)
	if sealed.Status != "SEALED" || sealed.ETag == v.ETag {
		t.Fatalf("sealed: %+v", sealed)
	}
	if out := result[Version](t, f.seal(v, "seal", v.ETag, v.Digest), 200, 0); out.ETag != sealed.ETag {
		t.Fatal("seal replay did not return original receipt")
	}
	failure(t, f.seal(v, "seal", sealed.ETag, v.Digest), ReplayClash)
	failure(t, f.seal(v, "new-attempt", sealed.ETag, v.Digest), Conflict)
	deps := result[struct {
		VersionID    string      `json:"version_id"`
		Dependencies []Reference `json:"dependency_refs"`
		Digest       string      `json:"digest"`
	}](t, f.call("GET", depURL, "manage", "", ""), 200, 0)
	if deps.VersionID != v.ID || deps.Dependencies == nil || len(deps.Dependencies) != 0 || deps.Digest != v.Digest {
		t.Fatalf("dependencies: %+v", deps)
	}
	s := result[snapshot](t, f.call("GET", "/catalog?engine=HARNESS", "runtime", "", ""), 200, 0)
	if s.Items == nil || len(s.Items) != 0 {
		t.Fatalf("seal incorrectly published a binding: %+v", s)
	}
}

func TestListScopeAndPaging(t *testing.T) {
	f := setup(t)
	empty := result[page](t, f.call("GET", base, "manage", "", ""), 200, 0)
	if empty.Items == nil || len(empty.Items) != 0 || empty.Next != nil {
		t.Fatalf("empty list: %+v", empty)
	}
	r := f.register(t, "one")
	f.register(t, "two")
	prefix := base + "?limit=1&kind=CODE&q=ORDERS"
	first := result[page](t, f.call("GET", prefix, "manage", "", ""), 200, 0)
	if first.Next == nil || len(first.Items) != 1 {
		t.Fatalf("first page: %+v", first)
	}
	cursor := "&cursor=" + url.QueryEscape(*first.Next)
	second := result[page](t, f.call("GET", prefix+cursor, "manage", "", ""), 200, 0)
	if second.Next != nil || len(second.Items) != 1 || second.Items[0].ID == first.Items[0].ID {
		t.Fatalf("second page: %+v", second)
	}
	failure(t, f.call("GET", base+"?limit=2&kind=CODE&q=ORDERS"+cursor, "manage", "", ""), Invalid)
	failure(t, f.call("GET", prefix+cursor+"!", "manage", "", ""), Invalid)
	f.adapters.denySubject = "bob"
	for _, token := range []string{"bob", "other-tenant", "other-env"} {
		failure(t, f.call("GET", prefix+cursor, token, "", ""), Invalid)
		failure(t, f.call("GET", base+"/"+r.ID, token, "", ""), NotFound)
		got := result[page](t, f.call("GET", base, token, "", ""), 200, 0)
		if got.Items == nil || len(got.Items) != 0 {
			t.Fatalf("%s: %+v", token, got)
		}
	}
}

func TestValidationAndIdentity(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		name, method, path, token, key, body string
		code                                 Code
	}{
		{"missing bearer", "GET", base, "", "", "", Unauthorized},
		{"expired bearer", "GET", base, "expired", "", "", Expired},
		{"wrong management audience", "GET", base, "runtime", "", "", Unauthorized},
		{"wrong runtime audience", "GET", "/catalog?engine=HARNESS", "manage", "", "", Unauthorized},
		{"untrusted project", "GET", "/catalog?engine=HARNESS&project_ref=project-b", "runtime", "", "", Forbidden},
		{"missing engine", "GET", "/catalog", "runtime", "", "", Invalid},
		{"duplicate query", "GET", base + "?limit=2&limit=3", "manage", "", "", Invalid},
		{"over page limit", "GET", base + "?limit=201", "manage", "", "", Invalid},
		{"missing key", "POST", base, "manage", "", codeBody, Missing},
		{"missing spec", "POST", base, "manage", "key", `{"kind":"CODE","name":"x","description":"x","owner_ref":"team-a"}`, Missing},
		{"explicit null", "POST", base, "manage", "key", strings.Replace(codeBody, `"kind":"CODE"`, `"kind":"CODE","visibility":null`, 1), InvalidFormat},
		{"explicit empty", "POST", base, "manage", "key", strings.Replace(codeBody, `"kind":"CODE"`, `"kind":"CODE","visibility":""`, 1), Invalid},
		{"duplicate field", "POST", base, "manage", "key", strings.Replace(codeBody, `"kind":"CODE"`, `"kind":"CODE","kind":"CODE"`, 1), InvalidFormat},
		{"unknown field", "POST", base, "manage", "key", strings.Replace(codeBody, `"kind":"CODE"`, `"kind":"CODE","extra":"x"`, 1), InvalidFormat},
		{"extra JSON", "POST", base, "manage", "key", codeBody + `{}`, InvalidFormat},
		{"too large", "POST", base, "manage", "key", codeBody + strings.Repeat(" ", 65536), InvalidFormat},
		{"reserved kind", "POST", base, "manage", "key", strings.Replace(codeBody, `"CODE"`, `"MODEL"`, 1), Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) { failure(t, f.call(tc.method, tc.path, tc.token, tc.key, tc.body), tc.code) })
	}
	failure(t, f.call("GET", base, "manage", "", "", "X-Task-Delegation", "not-authorized"), Unauthorized)
	f.register(t, "revoke")
	f.adapters.deny["resource.register"] = true
	failure(t, f.call("POST", base, "manage", "revoke", codeBody), Forbidden)
	f.adapters.policyErr = errors.New("test authorization outage")
	failure(t, f.call("GET", base, "manage", "", ""), PolicyDown)
}

func TestSourcesAndDependencyAuthorization(t *testing.T) {
	f := setup(t)
	f.adapters.classify = "RESTRICTED"
	restricted := f.register(t, "strict")
	if restricted.DataClass != "RESTRICTED" {
		t.Fatal(restricted.DataClass)
	}
	f.adapters.classify = "PUBLIC"
	failure(t, f.call("POST", base, "manage", "strict", codeBody), Conflict)
	r := f.register(t, "root")
	other := f.register(t, "dependency")
	service := fmt.Sprintf(`{"kind":"SERVICE","name":"Service","description":"Order API","owner_ref":"team-a","spec":{"related_code_ids":[%q],"test_deployment_ref":"test-order","production_deployment_ref":"prod-order"}}`, r.ID)
	result[Resource](t, f.call("POST", base, "manage", "service", service), 201, 0)
	failure(t, f.call("POST", base, "manage", "bad-deploy", strings.Replace(service, "prod-order", "test-order", 1)), Invalid)
	failure(t, f.call("POST", base, "other-env", "bad-scope", service), NotFound)
	dep := f.draft(t, other, "dep")
	v := f.draft(t, r, "with-deps", Reference{other.ID, dep.ID})
	failure(t, f.seal(v, "pending-deps", v.ETag, v.Digest), Conflict)
	result[Version](t, f.seal(dep, "seal-dep", dep.ETag, dep.Digest), 200, 0)
	f.adapters.denyResource = other.ID
	failure(t, f.seal(v, "denied-ref", v.ETag, v.Digest), NotFound)
	f.adapters.denyResource = ""
	f.adapters.classify = "RESTRICTED"
	failure(t, f.seal(v, "restrict", v.ETag, v.Digest), Conflict)
	f.adapters.classify = "PUBLIC"
	f.adapters.sourceErr = errors.New("test source outage")
	failure(t, f.seal(v, "source-down", v.ETag, v.Digest), DependencyDown)
	f.adapters.sourceErr = nil
	result[Version](t, f.seal(v, "valid", v.ETag, v.Digest), 200, 0)
	f.adapters.digest = "sha256:" + strings.Repeat("b", 64)
	failure(t, f.call("POST", base+"/"+other.ID+"/versions", "manage", "dep", `{"source_ref":"source-a"}`), Conflict)
	failure(t, f.seal(v, "valid", v.ETag, v.Digest), Conflict)
}

func TestRuntimeRevalidatesBefore304(t *testing.T) {
	f := setup(t)
	r := f.register(t, "code")
	v := f.draft(t, r, "draft")
	pending := f.draft(t, r, "pending")
	result[Version](t, f.seal(v, "seal", v.ETag, v.Digest), 200, 0)
	f.adapters.bindings = []ActiveBinding{{r.ID, v.ID, "cap-order"}, {r.ID, pending.ID, "cap-draft"}}
	path := "/catalog?engine=HARNESS"
	w := f.call("GET", path, "runtime", "", "")
	s := result[snapshot](t, w, 200, 0)
	tag := w.Header().Get("ETag")
	if len(s.Items) != 1 || s.Items[0] != (runtimeItem{r.ID, v.ID, "CODE", "cap-order"}) || s.Revision != "policy-1" || !strongETag.MatchString(tag) {
		t.Fatalf("runtime: %+v %v", s, w.Header())
	}
	conditional := func(path, token, match string) *httptest.ResponseRecorder {
		return f.call("GET", path, token, "", "", "If-None-Match", match)
	}
	w = conditional(path, "runtime", tag)
	result[any](t, w, 304, 0)
	if w.Body.Len() != 0 || w.Header().Get("ETag") != tag ||
		w.Header().Get("Cache-Control") != "private, no-cache, must-revalidate" {
		t.Fatalf("unexpected 304: %v %s", w.Header(), w.Body.String())
	}
	for _, tc := range []struct{ name, value string }{
		{"wildcard", "*"}, {"weak", "W/" + tag}, {"list", `"irrelevant,tag", ` + tag},
		{"malformed", tag + ` "invalid"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result[snapshot](t, conditional(path, "runtime", tc.value), 200, 0)
		})
	}
	result[snapshot](t, conditional("/catalog?engine=DIFY", "runtime", tag), 200, 0)
	failure(t, conditional(path, "expired", tag), Expired)
	f.adapters.deny["catalog.invoke"] = true
	w = conditional(path, "runtime", tag)
	s = result[snapshot](t, w, 200, 0)
	if len(s.Items) != 0 || w.Header().Get("ETag") == tag {
		t.Fatal("object revocation did not invalidate cache")
	}
	delete(f.adapters.deny, "catalog.invoke")
	f.adapters.deny["catalog.read"] = true
	failure(t, conditional(path, "runtime", tag), Forbidden)
	delete(f.adapters.deny, "catalog.read")
	f.adapters.bindingErr = errors.New("test binding outage")
	failure(t, conditional(path, "runtime", tag), DependencyDown)
	f.adapters.bindingErr = nil
	f.adapters.policyErr = errors.New("test policy outage")
	failure(t, conditional(path, "runtime", tag), PolicyDown)
	f.adapters.policyErr = nil
	f.adapters.revision = "policy-2"
	s = result[snapshot](t, conditional(path, "runtime", tag), 200, 0)
	if s.Revision != "policy-2" || len(s.Items) != 1 {
		t.Fatalf("policy revision did not refresh current items: %+v", s)
	}
	f.adapters.bindings = nil
	s = result[snapshot](t, conditional(path, "runtime", tag), 200, 0)
	if len(s.Items) != 0 {
		t.Fatal("unpublished item was retained")
	}
}

func TestRuntimeEngineScope(t *testing.T) {
	f := setup(t)
	r := f.register(t, "code")
	v := f.draft(t, r, "draft")
	result[Version](t, f.seal(v, "seal", v.ETag, v.Digest), 200, 0)
	f.adapters.bindings = []ActiveBinding{{r.ID, v.ID, "cap-order"}}
	harness := f.call("GET", "/catalog?engine=HARNESS", "runtime", "", "")
	tag := harness.Header().Get("ETag")
	for _, tc := range []struct {
		engine string
		count  int
		fault  Code
	}{
		{"HARNESS", 1, 0},
		{"WORKFLOW", 1, 0},
		{"DIFY", 0, 0},
		{"UNKNOWN", 0, Invalid},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			path := "/catalog?engine=" + tc.engine
			w := f.call("GET", path, "runtime", "", "")
			if tc.fault != 0 {
				failure(t, w, tc.fault)
				return
			}
			s := result[snapshot](t, w, 200, 0)
			if len(s.Items) != tc.count {
				t.Fatalf("items = %v, want %d", s.Items, tc.count)
			}
			if tc.engine != "HARNESS" && w.Header().Get("ETag") == tag {
				t.Fatal("validator crossed an engine scope")
			}
		})
	}
}

func TestConcurrentSeal(t *testing.T) {
	f := setup(t)
	r := f.register(t, "register")
	v := f.draft(t, r, "draft")
	const n = 12
	var wg sync.WaitGroup
	replies := make([]*httptest.ResponseRecorder, n)
	for i := range replies {
		wg.Add(1)
		go func(i int) { defer wg.Done(); replies[i] = f.seal(v, fmt.Sprintf("seal-%d", i), v.ETag, v.Digest) }(i)
	}
	wg.Wait()
	var successes int
	for _, reply := range replies {
		if reply.Code == 200 {
			result[Version](t, reply, 200, 0)
			successes++
		} else {
			failure(t, reply, StaleETag)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful seal; got %d", successes)
	}
}
