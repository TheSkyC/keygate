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

func TestPlanActivationTermScope(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	product := &model.Product{Name: "Device pass", Slug: "device-pass-" + f.suffix, Type: "desktop"}
	if err := f.s.CreateProduct(f.ctx, product); err != nil {
		t.Fatal(err)
	}
	data := func(out map[string]any) map[string]any {
		d, _ := out["data"].(map[string]any)
		return d
	}
	body := func(slug, licenseType string, minutes, maxActivations int, scope string) string {
		return fmt.Sprintf(
			`{"product_id":%q,"name":"Device pass","slug":"%s-%s","license_type":%q,"activation_term_minutes":%d,"max_activations":%d,"activation_term_scope":%q}`,
			product.ID, slug, f.suffix, licenseType, minutes, maxActivations, scope,
		)
	}

	code, out := f.call(h.CreatePlan, http.MethodPost, "/admin/plans",
		body("device", "perpetual", 1440, 100, "device"), nil)
	if code != http.StatusCreated || data(out)["activation_term_scope"] != "device" {
		t.Fatalf("create device-scoped plan = %d %v", code, out)
	}
	id := data(out)["id"].(string)
	update := func(raw string) (int, map[string]any) {
		return f.call(h.UpdatePlan, http.MethodPut, "/admin/plans/"+id, raw, nil,
			gin.Param{Key: "id", Value: id})
	}

	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"device scope without term", http.StatusBadRequest, body("zero", "perpetual", 0, 100, "device")},
		{"device scope without seats", http.StatusBadRequest, body("zero-seats", "perpetual", 1440, 0, "device")},
		{"device scope on subscription", http.StatusBadRequest, body("sub", "subscription", 120, 100, "device")},
		{"unknown scope", http.StatusBadRequest, body("unknown", "perpetual", 1440, 100, "account")},
	} {
		got, out := f.call(h.CreatePlan, http.MethodPost, "/admin/plans", tc.body, nil)
		if got != tc.code {
			t.Errorf("%s: create = %d %v, want %d", tc.name, got, out, tc.code)
		}
	}

	if code, out := update(`{"activation_term_minutes":0}`); code != http.StatusBadRequest {
		t.Fatalf("clearing term on device scope = %d %v, want 400", code, out)
	}
	if code, out := update(`{"max_activations":0}`); code != http.StatusBadRequest {
		t.Fatalf("clearing seats on device scope = %d %v, want 400", code, out)
	}
	if code, out := update(`{"activation_term_scope":"license"}`); code != http.StatusOK ||
		data(out)["activation_term_scope"] != "license" {
		t.Fatalf("switch to license scope = %d %v", code, out)
	}
	if code, out := update(`{"activation_term_scope":"device"}`); code != http.StatusOK ||
		data(out)["activation_term_scope"] != "device" {
		t.Fatalf("switch back to device scope = %d %v", code, out)
	}
	if code, out := update(`{"license_type":"subscription"}`); code != http.StatusOK ||
		data(out)["activation_term_scope"] != "license" {
		t.Fatalf("retiring perpetual type = %d %v, want scope license", code, out)
	}
}
