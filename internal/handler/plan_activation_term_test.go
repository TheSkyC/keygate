package handler

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestPlanActivationTerm(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	product := &model.Product{Name: "Activation", Slug: "activation-" + f.suffix, Type: "hybrid"}
	if err := f.s.CreateProduct(f.ctx, product); err != nil {
		t.Fatal(err)
	}
	data := func(out map[string]any) map[string]any {
		d, _ := out["data"].(map[string]any)
		return d
	}
	create := func(slug, licenseType, termField string, term int) (int, map[string]any) {
		body := fmt.Sprintf(
			`{"product_id":%q,"name":"Day pass","slug":"%s-%s","license_type":%q,%q:%d}`,
			product.ID, slug, f.suffix, licenseType, termField, term,
		)
		return f.call(h.CreatePlan, http.MethodPost, "/admin/plans", body, nil)
	}
	update := func(id, body string) (int, map[string]any) {
		return f.call(h.UpdatePlan, http.MethodPut, "/admin/plans/"+id, body, nil,
			gin.Param{Key: "id", Value: id})
	}

	code, out := create("hours", "perpetual", "activation_term_minutes", 120)
	if code != http.StatusCreated ||
		data(out)["activation_term_minutes"] != float64(120) ||
		data(out)["activation_term_days"] != float64(0) {
		t.Fatalf("create perpetual activation term = %d %v", code, out)
	}
	plan := data(out)
	id := plan["id"].(string)

	// Older API clients still send days. They are converted to minutes, while
	// both fields remain visible in the response.
	if code, out := update(id, `{"activation_term_days":7}`); code != http.StatusOK ||
		data(out)["activation_term_minutes"] != float64(7*24*60) ||
		data(out)["activation_term_days"] != float64(7) {
		t.Fatalf("update legacy day term = %d %v", code, out)
	}
	// Minutes are authoritative when both fields are present.
	if code, out := update(id, `{"activation_term_minutes":720,"activation_term_days":7}`); code != http.StatusOK ||
		data(out)["activation_term_minutes"] != float64(720) ||
		data(out)["activation_term_days"] != float64(0) {
		t.Fatalf("update minute term = %d %v", code, out)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"negative minutes", `{"activation_term_minutes":-1}`},
		{"too many minutes", `{"activation_term_minutes":5256001}`},
		{"too many legacy days", `{"activation_term_days":3651}`},
	} {
		if code, out := update(id, tc.body); code != http.StatusBadRequest {
			t.Errorf("%s: update = %d %v, want 400", tc.name, code, out)
		}
	}
	if code, out := create("subscription", "subscription", "activation_term_minutes", 120); code != http.StatusBadRequest {
		t.Fatalf("subscription with activation term = %d %v, want 400", code, out)
	}

	// Retiring the perpetual type clears the term, including a stale term
	// sent by a client that had not yet hidden the field. The plan has no
	// licences, so the existing type-change guard permits it.
	if code, out := update(id, `{"license_type":"subscription","activation_term_minutes":720}`); code != http.StatusOK ||
		data(out)["activation_term_minutes"] != float64(0) ||
		data(out)["activation_term_days"] != float64(0) {
		t.Fatalf("change to subscription = %d %v, want activation term cleared", code, out)
	}
}
