package handler

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

var testSortColumns = map[string]sortCol{
	"created_at": {Expr: "license.created_at", Desc: true},
	"email":      {Expr: "license.email"},
	"status":     {Expr: "license.status"},
}

// What ?sort= and ?order= resolve to. The allowlist is the security
// boundary: the expression that reaches the ORDER BY has to be one of
// ours no matter what the caller sent.
func TestListSort(t *testing.T) {
	for _, tc := range []struct {
		query    string
		wantExpr string
		wantDesc bool
	}{
		// Nothing asked for: the endpoint's default column, in the
		// direction that column reads in.
		{"", "license.created_at", true},
		{"?sort=created_at", "license.created_at", true},
		// A name column defaults the other way round. One default per
		// endpoint would have sent this back Z to A.
		{"?sort=email", "license.email", false},
		{"?sort=status", "license.status", false},
		// An explicit order wins over the column's own default, both ways.
		{"?sort=created_at&order=asc", "license.created_at", false},
		{"?sort=email&order=desc", "license.email", true},
		{"?order=asc", "license.created_at", false},
		// An empty ?sort= reads as "not asked for", not as an unknown
		// column: a client that clears its own state still gets a list.
		{"?sort=", "license.created_at", true},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/admin/licenses"+tc.query, nil)
		got, ok := listSort(c, testSortColumns, "created_at")
		if !ok {
			t.Errorf("listSort(%q) refused, want accepted (%d)", tc.query, w.Code)
			continue
		}
		if got.Expr != tc.wantExpr || got.Desc != tc.wantDesc {
			t.Errorf("listSort(%q) = {Expr:%q Desc:%v}, want {Expr:%q Desc:%v}",
				tc.query, got.Expr, got.Desc, tc.wantExpr, tc.wantDesc)
		}
	}
}

// Anything not in the allowlist is refused rather than quietly served
// in the default order, and refused before it can reach a query.
func TestListSortRejects(t *testing.T) {
	for _, tc := range []struct {
		query    string
		wantCode string
	}{
		{"?sort=nope", "INVALID_SORT"},
		{"?sort=license.created_at", "INVALID_SORT"},
		{"?sort=id", "INVALID_SORT"},
		// The shapes an injection attempt takes, spelled the way a
		// client would have to send them. None is a key in the map,
		// so none gets past this function.
		{"?sort=" + url.QueryEscape("email; DROP TABLE licenses"), "INVALID_SORT"},
		{"?sort=" + url.QueryEscape("email--"), "INVALID_SORT"},
		{"?sort=" + url.QueryEscape("(SELECT 1)"), "INVALID_SORT"},
		{"?sort=email&order=" + url.QueryEscape("asc; DELETE FROM licenses"), "INVALID_ORDER"},
		// Case matters: "ASC" is not the spelling the contract names.
		{"?sort=email&order=ASC", "INVALID_ORDER"},
		{"?sort=email&order=ascending", "INVALID_ORDER"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/admin/licenses"+tc.query, nil)
		got, ok := listSort(c, testSortColumns, "created_at")
		if ok {
			t.Errorf("listSort(%q) accepted and returned %q, want refused", tc.query, got.Expr)
			continue
		}
		if got.Expr != "" {
			t.Errorf("listSort(%q) refused but still returned Expr %q", tc.query, got.Expr)
		}
		if w.Code != 400 {
			t.Errorf("listSort(%q) status = %d, want 400", tc.query, w.Code)
		}
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("listSort(%q) body is not the error envelope: %v", tc.query, err)
		}
		if body.Error.Code != tc.wantCode {
			t.Errorf("listSort(%q) code = %q, want %q", tc.query, body.Error.Code, tc.wantCode)
		}
	}
}

// The refusal has to say what would have worked, in a stable order, or
// it is a 400 the caller can only fix by reading the source.
func TestListSortErrorNamesTheColumns(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/admin/licenses?sort=nope", nil)
	listSort(c, testSortColumns, "created_at")

	msg := w.Body.String()
	for name := range testSortColumns {
		if !strings.Contains(msg, name) {
			t.Errorf("refusal does not mention sortable column %q: %s", name, msg)
		}
	}
	if !strings.Contains(msg, "created_at, email, status") {
		t.Errorf("column list is not in a stable order: %s", msg)
	}
}

// Every column the license list advertises has to resolve to one exact,
// table-qualified expression. Comparing against the expected map is
// stronger than rejecting punctuation: the email expression deliberately
// contains a quoted empty string so NULLIF can turn it into NULL, while
// every other value remains fixed in source.
func TestLicenseSortColumnsAreQualified(t *testing.T) {
	want := map[string]string{
		"created_at":  "license.created_at",
		"valid_until": "license.valid_until",
		"email":       "NULLIF(lower(license.email), '')",
		"status":      "license.status",
		"product":     "product.name",
		"plan":        "plan.name",
	}
	if len(licenseSortColumns) != len(want) {
		t.Fatalf("license sort columns = %d, want %d", len(licenseSortColumns), len(want))
	}
	for name, expr := range want {
		col, ok := licenseSortColumns[name]
		if !ok {
			t.Errorf("license sort column %q is missing", name)
			continue
		}
		if col.Expr != expr {
			t.Errorf("license sort column %q = %q, want %q", name, col.Expr, expr)
		}
	}
}

// The refusal quotes back what was asked for, so what was asked for
// has to be bounded. A query string can carry a great deal of it, and
// echoing it whole makes a 400 an amplifier: what goes in comes back,
// and goes into every log line that records the error.
func TestListSortRefusalDoesNotEchoTheWholeQuery(t *testing.T) {
	huge := strings.Repeat("a", 50000)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/admin/licenses?sort="+url.QueryEscape(huge), nil)

	if _, ok := listSort(c, testSortColumns, "created_at"); ok {
		t.Fatal("a 50k column name was accepted")
	}
	if w.Code != 400 {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if n := w.Body.Len(); n > 1000 {
		t.Errorf("refusal is %d bytes for a %d byte input; it should not scale with the query", n, len(huge))
	}
	// It still has to say enough to be useful.
	if !strings.Contains(w.Body.String(), "aaaa") {
		t.Error("the refusal no longer shows any of what was asked for")
	}
	for name := range testSortColumns {
		if !strings.Contains(w.Body.String(), name) {
			t.Errorf("the refusal stopped naming the valid column %q", name)
		}
	}
}
