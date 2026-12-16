package handler

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/tabloy/keygate/internal/model"
)

func TestRiskPolicyTemplatesAreListedAndCreateOrdinaryObservePolicies(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead, model.ScopeRiskPolicyWrite}}
	boundB := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeRiskPolicyWrite}}

	code, out := f.call(h.ListPolicyTemplates, http.MethodGet, "/admin/risk/policy-templates", "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list templates = %d %v", code, out)
	}
	templates, ok := riskData(t, out)["templates"].([]any)
	if !ok || len(templates) == 0 {
		t.Fatalf("templates = %#v, want non-empty array", riskData(t, out)["templates"])
	}

	body := fmt.Sprintf(`{"template_id":"verify_failure_burst","scope_type":"product","scope_id":%q,"enabled":true,"priority":5}`, f.prodA.ID)
	code, out = f.call(h.CreatePolicyFromTemplate, http.MethodPost, "/admin/risk/policies/from-template", body, boundA)
	if code != http.StatusCreated {
		t.Fatalf("create from template = %d %v", code, out)
	}
	policy := riskData(t, out)
	version, ok := policy["active_version"].(map[string]any)
	if !ok {
		t.Fatalf("created policy missing active_version: %v", policy)
	}
	if version["mode"] != "observe" {
		t.Fatalf("template policy mode = %v, want observe", version["mode"])
	}
	if policy["name"] != "Verification failure burst" {
		t.Fatalf("default template policy name = %v", policy["name"])
	}
	if _, ok := version["rules"].([]any); !ok {
		t.Fatalf("template policy rules = %T, want array", version["rules"])
	}

	body = fmt.Sprintf(`{"template_id":"verify_failure_burst","scope_type":"product","scope_id":%q,"enabled":true}`, f.prodB.ID)
	code, out = f.call(h.CreatePolicyFromTemplate, http.MethodPost, "/admin/risk/policies/from-template", body, boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product template create = %d %v, want PRODUCT_SCOPE_MISMATCH", code, out)
	}

	code, out = f.call(h.CreatePolicyFromTemplate, http.MethodPost, "/admin/risk/policies/from-template", `{"template_id":"missing","scope_type":"system"}`, boundB)
	if code != http.StatusNotFound || errCode(out) != "RISK_POLICY_TEMPLATE_NOT_FOUND" {
		t.Fatalf("missing template = %d %v", code, out)
	}
}
