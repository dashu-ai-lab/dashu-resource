package resourcecatalog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const base = "/internal/v1/resources"

var correlation = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var strongETag = regexp.MustCompile(`^"[\x21\x23-\x7e]{1,128}"$`)

type endpoint func(http.ResponseWriter, *http.Request, Principal) error

type envelope struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

// Handler mounts the resource domain endpoints. The host must expose /internal
// only on its private listener. /catalog uses a different authentication audience.
func (c *Catalog) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET "+base, c.secure(Management, c.listHTTP))
	m.HandleFunc("POST "+base, c.secure(Management, c.registerHTTP))
	m.HandleFunc("GET "+base+"/{resource_id}", c.secure(Management, c.resourceHTTP))
	m.HandleFunc("POST "+base+"/{resource_id}/versions", c.secure(Management, c.versionCreateHTTP))
	// This supporting read is the address returned by version creation's Location.
	m.HandleFunc("GET "+base+"/{resource_id}/versions/{version_id}", c.secure(Management, c.versionHTTP))
	m.HandleFunc("POST "+base+"/{resource_id}/versions/{version_id}/seal", c.secure(Management, c.sealHTTP))
	m.HandleFunc("GET /internal/v1/versions/{version_id}/dependencies", c.secure(Management, c.dependenciesHTTP))
	m.HandleFunc("GET /catalog", c.secure(Runtime, c.runtimeHTTP))
	return catalogHTTP(m)
}

func catalogHTTP(m *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w = headWriter{w}
		}
		w.Header().Set("Cache-Control", "no-store")
		id, ok := oneHeader(r, "X-Request-ID")
		if !ok || !correlation.MatchString(id) {
			var err error
			id, err = newID()
			if err != nil {
				fail(w, Internal)
				return
			}
		}
		w.Header().Set("X-Request-ID", id)
		if _, pat := m.Handler(r); pat == "" {
			allowed := make([]string, 0, 3)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				copy := r.Clone(r.Context())
				copy.Method = method
				if _, p := m.Handler(copy); p != "" {
					allowed = append(allowed, method)
					if method == http.MethodGet {
						allowed = append(allowed, http.MethodHead)
					}
				}
			}
			if len(allowed) > 0 {
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			fail(w, NotFound)
			return
		}
		m.ServeHTTP(w, r)
	})
}

type headWriter struct{ http.ResponseWriter }

func (w headWriter) Write(b []byte) (int, error) { return len(b), nil }

func (c *Catalog) secure(audience string, fn endpoint) http.HandlerFunc {
	return secure(c.security.Authenticate, audience, false, fn)
}

func secure(auth func(context.Context, Credentials) (Principal, error), audience string, requireDelegation bool, fn endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := oneHeader(r, "Authorization")
		parts := strings.Fields(raw)
		if !ok || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, Unauthorized)
			return
		}
		delegation, ok := oneHeader(r, "X-Task-Delegation")
		if !ok || (strings.TrimSpace(delegation) == "" && (requireDelegation || len(r.Header.Values("X-Task-Delegation")) != 0)) {
			fail(w, Unauthorized)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		p, err := auth(ctx, Credentials{parts[1], delegation, audience})
		if err != nil {
			code := adapterCode(err, PolicyDown)
			if code == Unauthorized || code == Expired {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			fail(w, code)
			return
		}
		if !validID(p.Tenant) || !validID(p.Environment) || !validID(p.Client) || !validID(p.Subject) || !validID(p.ScopeRevision) || (p.Project != "" && !validID(p.Project)) {
			fail(w, Unauthorized)
			return
		}
		if err = fn(w, r.WithContext(ctx), p); err != nil {
			fail(w, err)
		}
	}
}

func oneHeader(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	if len(v) == 0 {
		return "", true
	}
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}
func idem(r *http.Request) (string, error) {
	key, ok := oneHeader(r, "Idempotency-Key")
	if !ok {
		return "", Invalid
	}
	if key == "" {
		return "", Missing
	}
	if len(key) > 128 || !validID(key) || strings.ContainsAny(key, " ,") {
		return "", Invalid
	}
	return key, nil
}

func jsonBody(w http.ResponseWriter, r *http.Request, dst any) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return InvalidFormat
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return InvalidFormat
	}
	scan := json.NewDecoder(strings.NewReader(string(data)))
	scan.UseNumber()
	first, err := scan.Token()
	if err != nil || first != json.Delim('{') || scanObject(scan, 0) != nil {
		return InvalidFormat
	}
	if _, err = scan.Token(); err != io.EOF {
		return InvalidFormat
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return InvalidFormat
	}
	return nil
}

// Reject duplicate fields and explicit null before typed decoding so omission and
// null do not silently share the same Go zero value. Limit nesting as well as bytes.
func scanObject(d *json.Decoder, depth int) error {
	seen := make(map[string]bool)
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok || seen[k] || k != strings.ToLower(k) {
			return InvalidFormat
		}
		seen[k] = true
		if err = scanValue(d, depth+1); err != nil {
			return err
		}
	}
	t, err := d.Token()
	if err != nil || t != json.Delim('}') {
		return InvalidFormat
	}
	return nil
}
func scanValue(d *json.Decoder, depth int) error {
	if depth > 12 {
		return InvalidFormat
	}
	t, err := d.Token()
	if err != nil || t == nil {
		return InvalidFormat
	}
	switch t {
	case json.Delim('{'):
		return scanObject(d, depth)
	case json.Delim('['):
		for d.More() {
			if err := scanValue(d, depth+1); err != nil {
				return err
			}
		}
		t, e := d.Token()
		if e != nil || t != json.Delim(']') {
			return InvalidFormat
		}
	}
	return nil
}

func query(r *http.Request, allowed ...string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, Invalid
	}
	for k, v := range q {
		ok := false
		for _, name := range allowed {
			if k == name {
				ok = true
				break
			}
		}
		if !ok || len(v) != 1 {
			return nil, Invalid
		}
	}
	return q, nil
}
func pathID(r *http.Request, name string) (string, error) {
	id := r.PathValue(name)
	if !validID(id) {
		return "", Invalid
	}
	return id, nil
}

func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope{0, "success", data})
}
func fail(w http.ResponseWriter, err error) {
	var code Code
	if !errors.As(err, &code) || errorText[code] == "" {
		code = Internal
	}
	if code == Unauthorized || code == Expired {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Del("ETag")
	w.Header().Del("Location")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(int(code) / 1000)
	_ = json.NewEncoder(w).Encode(envelope{code, errorText[code], nil})
}

func (c *Catalog) listHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	q, err := query(r, "kind", "q", "limit", "cursor")
	if err != nil {
		return err
	}
	f := pageFilter{Kind: q.Get("kind"), Query: strings.ToLower(strings.TrimSpace(q.Get("q"))), Limit: 50}
	if q.Has("kind") && specs[f.Kind] == nil {
		return Invalid
	}
	if q.Get("q") != "" && !validText(q.Get("q"), 100) {
		return Invalid
	}
	if q.Has("limit") {
		f.Limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || f.Limit < 1 || f.Limit > 200 {
			return Invalid
		}
	}
	if q.Has("cursor") {
		f.Last, err = c.decodeCursor(p, q.Get("cursor"), f)
		if err != nil {
			return err
		}
	}
	items, next, err := c.list(r.Context(), p, f)
	if err != nil {
		return err
	}
	respond(w, 200, struct {
		Items []Resource `json:"items"`
		Next  *string    `json:"next_cursor"`
	}{items, next})
	return nil
}
func (c *Catalog) registerHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	key, err := idem(r)
	if err != nil {
		return err
	}
	var body struct {
		Registration
		Visibility *string `json:"visibility"`
		DataClass  *string `json:"data_class"`
	}
	if err = jsonBody(w, r, &body); err != nil {
		return err
	}
	in := body.Registration
	if body.Visibility != nil {
		if *body.Visibility == "" {
			return Invalid
		}
		in.Visibility = *body.Visibility
	}
	if body.DataClass != nil {
		if *body.DataClass == "" {
			return Invalid
		}
		in.DataClass = *body.DataClass
	}
	out, err := c.register(r.Context(), p, key, in)
	if err != nil {
		return err
	}
	w.Header().Set("Location", base+"/"+out.ID)
	respond(w, 201, out)
	return nil
}
func (c *Catalog) resourceHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	id, err := pathID(r, "resource_id")
	if err != nil {
		return err
	}
	out, err := c.visible(r.Context(), p, id)
	if err != nil {
		return err
	}
	respond(w, 200, out)
	return nil
}
func (c *Catalog) versionCreateHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	rid, err := pathID(r, "resource_id")
	if err != nil {
		return err
	}
	key, err := idem(r)
	if err != nil {
		return err
	}
	var in versionInput
	if err = jsonBody(w, r, &in); err != nil {
		return err
	}
	out, err := c.createVersion(r.Context(), p, rid, key, in)
	if err != nil {
		return err
	}
	w.Header().Set("Location", base+"/"+rid+"/versions/"+out.ID)
	w.Header().Set("ETag", out.ETag)
	respond(w, 201, out)
	return nil
}
func (c *Catalog) versionHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	rid, err := pathID(r, "resource_id")
	if err != nil {
		return err
	}
	vid, err := pathID(r, "version_id")
	if err != nil {
		return err
	}
	_, out, err := c.readVersion(r.Context(), p, rid, vid)
	if err != nil {
		return err
	}
	w.Header().Set("ETag", out.ETag)
	respond(w, 200, out)
	return nil
}
func (c *Catalog) sealHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	rid, err := pathID(r, "resource_id")
	if err != nil {
		return err
	}
	vid, err := pathID(r, "version_id")
	if err != nil {
		return err
	}
	key, err := idem(r)
	if err != nil {
		return err
	}
	match, ok := oneHeader(r, "If-Match")
	if !ok {
		return Invalid
	}
	if match == "" {
		return Missing
	}
	if !strongETag.MatchString(match) {
		return Invalid
	}
	var in struct {
		Expected string `json:"expected_digest"`
	}
	if err = jsonBody(w, r, &in); err != nil {
		return err
	}
	out, err := c.seal(r.Context(), p, rid, vid, key, match, in.Expected)
	if err != nil {
		return err
	}
	w.Header().Set("ETag", out.ETag)
	respond(w, 200, out)
	return nil
}
func (c *Catalog) dependenciesHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	vid, err := pathID(r, "version_id")
	if err != nil {
		return err
	}
	res, v, err := c.readVersion(r.Context(), p, "", vid)
	if err != nil {
		return err
	}
	if err = c.require(r.Context(), p, accessTo("resource.dependencies.read", res, vid), Forbidden); err != nil {
		return err
	}
	if v.Status != "SEALED" {
		return Conflict
	}
	if err = c.checkDependencies(r.Context(), p, v.Dependencies, true); err != nil {
		return err
	}
	respond(w, 200, struct {
		VersionID    string      `json:"version_id"`
		Dependencies []Reference `json:"dependency_refs"`
		Digest       string      `json:"digest"`
	}{v.ID, v.Dependencies, v.Digest})
	return nil
}
func (c *Catalog) runtimeHTTP(w http.ResponseWriter, r *http.Request, p Principal) error {
	q, err := query(r, "engine", "project_ref")
	if err != nil {
		return err
	}
	engine, project := q.Get("engine"), q.Get("project_ref")
	switch engine {
	case "HARNESS", "WORKFLOW", "DIFY":
		// 旧 DIFY 入口保留独立授权和绑定范围，不与 WORKFLOW 互相回退。
	default:
		return Invalid
	}
	if q.Has("project_ref") && !validID(project) {
		return Invalid
	}
	if p.Project != "" && project != "" && p.Project != project {
		return Forbidden
	}
	if project == "" {
		project = p.Project
	}
	items, revision, err := c.runtime(r.Context(), p, engine, project)
	if err != nil {
		return err
	}
	out := struct {
		Items    []runtimeItem `json:"items"`
		Revision string        `json:"policy_revision"`
	}{items, revision}
	tag := `"` + fingerprint(struct {
		P               Principal
		Engine, Project string
		Data            any
	}{p, engine, project, out}) + `"`
	w.Header().Set("ETag", tag)
	w.Header().Set("Cache-Control", "private, no-cache, must-revalidate")
	w.Header().Set("Vary", "Authorization, X-Task-Delegation")
	// 完成当次绑定与权限检查后，只允许同一范围的单个强标签命中。
	// 弱标签、列表和通配条件不用于复用目录，改为返回当前完整快照。
	validators := r.Header.Values("If-None-Match")
	if len(validators) == 1 && strings.TrimSpace(validators[0]) == tag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	respond(w, 200, out)
	return nil
}
