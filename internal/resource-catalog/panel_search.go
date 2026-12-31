package resourcecatalog

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	maxPanelCandidates = 1000
	panelDecisionBatch = 100
	panelCursorTTL     = 5 * time.Minute
)

// PanelCandidateCatalog returns a complete bounded candidate snapshot, not an
// employee-visible list. An overflow must never be treated as a complete page.
type PanelCandidateCatalog interface {
	PanelCatalogRead
	ReadPanelCandidates(context.Context, Principal, string) ([]PanelCatalogRecord, error)
}

type scannedPanelAuthority struct {
	*panelAuthority
	candidates PanelCandidateCatalog
	cipher     cipher.AEAD
	clock      func() time.Time
}

// NewScannedPanelAuthority is the bounded, live-policy search implementation.
// It uses no persistent ACL cache. Replicas must share a protected 32-byte key;
// rotating it invalidates old cursors. This is not an unbounded search index.
func NewScannedPanelAuthority(catalog PanelCandidateCatalog, access PanelAccessDecisions,
	release PanelReleaseRead, key []byte, clock func() time.Time) (PanelAuthority, error) {
	if catalog == nil || access == nil || release == nil || len(key) != 32 || clock == nil {
		return nil, errors.New("panel scan requires catalog, policy, release, 32-byte cursor key and clock")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	codec, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &scannedPanelAuthority{&panelAuthority{catalog: catalog, access: access, release: release},
		catalog, codec, clock}, nil
}

type panelCursor struct {
	Waterline [32]byte
	Offset    int
	Expires   int64
}

func panelCursorScope(p Principal, q PanelQuery) []byte {
	q.Cursor = ""
	// Bind every query condition (including limit), client, scope revision and
	// subject. No identity or search text is carried in the public cursor.
	encoded, _ := json.Marshal(struct {
		Principal Principal
		Query     PanelQuery
	}{p, q})
	return append([]byte("resource-panel:v1:"), encoded...)
}

func (a *scannedPanelAuthority) decodeCursor(p Principal, q PanelQuery, now time.Time) (panelCursor, error) {
	if q.Cursor == "" {
		return panelCursor{Expires: now.Add(panelCursorTTL).Unix()}, nil
	}
	var c panelCursor
	if len(q.Cursor) > 2048 {
		return c, Invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(q.Cursor)
	n := a.cipher.NonceSize()
	if err != nil || len(raw) <= n {
		return c, Invalid
	}
	data, err := a.cipher.Open(nil, raw[:n], raw[n:], panelCursorScope(p, q))
	if err != nil || json.Unmarshal(data, &c) != nil || c.Offset < 1 || c.Offset > maxPanelCandidates ||
		c.Expires <= now.Unix() {
		return panelCursor{}, Invalid
	}
	return c, nil
}

func (a *scannedPanelAuthority) encodeCursor(p Principal, q PanelQuery, c panelCursor) (*string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, DependencyDown
	}
	nonce := make([]byte, a.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, DependencyDown
	}
	encoded := base64.RawURLEncoding.EncodeToString(a.cipher.Seal(nonce, nonce, data, panelCursorScope(p, q)))
	return &encoded, nil
}

func managementPanelFilter(q PanelQuery) bool {
	return q.Status != "" || q.Runtime != "" || q.Owner != "" || q.Group != "" || q.Origin != ""
}

func (a *scannedPanelAuthority) ListPanelResources(ctx context.Context, p Principal,
	q PanelQuery) ([]PanelFact, *string, error) {
	if !validEntitlementPrincipal(p) || !validText(p.Client, 512) {
		return nil, nil, Unauthorized
	}
	if q.Environment != p.Environment || (p.Project != "" && q.Project != p.Project) {
		return nil, nil, Forbidden
	}
	if q.Limit < 1 || q.Limit > 100 {
		return nil, nil, Invalid
	}
	// Reauthorize even if the catalog is empty or the cursor is invalid.
	if managementPanelFilter(q) {
		if err := a.AuthorizePanelFilters(ctx, p, q); err != nil {
			return nil, nil, err
		}
	}
	c, err := a.decodeCursor(p, q, a.clock())
	if err != nil {
		return nil, nil, err
	}
	facts, waterline, err := a.scan(ctx, p, q)
	if err != nil {
		return nil, nil, err
	}
	// A changed authorized result invalidates the old page, including changes
	// before the offset. Hidden rows do not contribute to the waterline.
	if q.Cursor != "" && (c.Waterline != waterline || c.Offset >= len(facts)) {
		return nil, nil, Invalid
	}
	start := c.Offset
	end := min(start+q.Limit, len(facts))
	if end == len(facts) {
		return facts[start:end], nil, nil
	}
	if c.Expires <= a.clock().Unix() {
		return nil, nil, Invalid
	}
	c.Waterline, c.Offset = waterline, end
	next, err := a.encodeCursor(p, q, c)
	if err != nil {
		return nil, nil, err
	}
	return facts[start:end], next, nil
}

func (a *scannedPanelAuthority) scan(ctx context.Context, p Principal, q PanelQuery) ([]PanelFact, [32]byte, error) {
	var waterline [32]byte
	rows, err := a.candidates.ReadPanelCandidates(ctx, p, q.Project)
	if err != nil {
		return nil, waterline, err
	}
	if rows == nil || len(rows) > maxPanelCandidates {
		return nil, waterline, DependencyDown
	}
	rows = slices.Clone(rows)
	slices.SortFunc(rows, func(a, b PanelCatalogRecord) int { return strings.Compare(a.Ref.ID, b.Ref.ID) })
	for i, row := range rows {
		if !panelID(row.Ref.ID) || !panelID(row.Ref.Revision) || row.Tenant != p.Tenant ||
			row.Environment != p.Environment || (q.Project != "" && row.Project != q.Project) ||
			(row.Management.Project != "" && row.Management.Project != row.Project) ||
			(i > 0 && rows[i-1].Ref.ID == row.Ref.ID) {
			return nil, waterline, DependencyDown
		}
	}
	if len(rows) == 0 {
		// Even an empty catalog requires a successful online policy response.
		decisions, err := a.access.DecidePanelAccess(ctx, p, q.PanelScope, rows)
		if err != nil || decisions == nil || len(decisions) != 0 {
			return nil, waterline, PolicyDown
		}
	}
	facts := []PanelFact{}
	views := []panelView{}
	for batch := range slices.Chunk(rows, panelDecisionBatch) {
		eligible, err := a.projectRows(ctx, p, q.PanelScope, batch, false, true)
		if err != nil {
			return nil, waterline, err
		}
		for _, f := range eligible {
			v, _, err := projectPanel(q.PanelScope, f, false)
			if err != nil {
				return nil, waterline, err
			}
			if (managementPanelFilter(q) && f.Management == nil) || !matchesPanel(q, v) || !matchesPanelText(q, v) {
				continue
			}
			facts = append(facts, f)
			views = append(views, v)
		}
	}
	// Recompute on every request, including when there are no matches. Hash
	// only the employee-visible projection, not raw IDs, revisions or counts.
	encoded, err := json.Marshal(views)
	if err != nil {
		return nil, waterline, DependencyDown
	}
	return facts, sha256.Sum256(encoded), nil
}

func matchesPanelText(q PanelQuery, v panelView) bool {
	term := strings.ToLower(q.Search)
	return term == "" || strings.Contains(strings.ToLower(v.Name), term) ||
		strings.Contains(strings.ToLower(v.Description), term)
}
