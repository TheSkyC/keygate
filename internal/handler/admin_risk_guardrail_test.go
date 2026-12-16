package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

func TestRiskGuardrailCRUDAndProductIsolation(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead, model.ScopeRiskPolicyWrite}}

	body := fmt.Sprintf(`{
		"scope_type":"product","scope_id":%q,
		"protect_inactive":true,
		"new_license_protection_minutes":90,
		"max_auto_duration_minutes":120,
		"allow_manual_override":false
	}`, f.prodA.ID)
	code, out := f.call(h.UpsertGuardrail, http.MethodPut, "/admin/risk/guardrails", body, boundA)
	if code != http.StatusOK {
		t.Fatalf("upsert product guardrail = %d %v", code, out)
	}
	saved := riskData(t, out)
	if saved["scope_type"] != "product" || saved["scope_id"] != f.prodA.ID ||
		saved["new_license_protection_minutes"] != float64(90) ||
		saved["max_auto_duration_minutes"] != float64(120) ||
		saved["allow_manual_override"] != false {
		t.Fatalf("saved guardrail = %#v", saved)
	}

	code, out = f.call(h.ListGuardrails, http.MethodGet, "/admin/risk/guardrails", "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list own guardrails = %d %v", code, out)
	}
	listed := riskData(t, out)
	rows, ok := listed["guardrails"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("guardrails = %T %#v, want one row", listed["guardrails"], listed["guardrails"])
	}
	effective, _ := listed["effective"].(map[string]any)
	if effective["new_license_protection_minutes"] != float64(90) || effective["allow_manual_override"] != false {
		t.Fatalf("effective guardrail = %#v", effective)
	}

	// A key bound to A cannot write B's product scope.
	bodyB := fmt.Sprintf(`{
		"scope_type":"product","scope_id":%q,"protect_inactive":true,
		"new_license_protection_minutes":0,"max_auto_duration_minutes":60,"allow_manual_override":true
	}`, f.prodB.ID)
	code, out = f.call(h.UpsertGuardrail, http.MethodPut, "/admin/risk/guardrails", bodyB, boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product guardrail write = %d %v, want 403", code, out)
	}

	// A bound key cannot create a deployment-wide system guardrail.
	bodySystem := `{"scope_type":"system","scope_id":"","protect_inactive":true,"new_license_protection_minutes":0,"max_auto_duration_minutes":60,"allow_manual_override":true}`
	code, out = f.call(h.UpsertGuardrail, http.MethodPut, "/admin/risk/guardrails", bodySystem, boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound key system guardrail write = %d %v, want 403", code, out)
	}

	// Delete removes the explicit row and the inherited defaults remain.
	target := "/admin/risk/guardrails?scope_type=product&scope_id=" + f.prodA.ID
	code, out = f.call(h.DeleteGuardrail, http.MethodDelete, target, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("delete guardrail = %d %v", code, out)
	}
	var count int
	if err := f.s.DB.NewRaw(`SELECT count(*) FROM risk_guardrails WHERE scope_type = 'product' AND scope_id = ?`, f.prodA.ID).Scan(f.ctx, &count); err != nil {
		t.Fatalf("count guardrails: %v", err)
	}
	if count != 0 {
		t.Fatalf("deleted guardrail still present")
	}
	code, out = f.call(h.DeleteGuardrail, http.MethodDelete, target, "", boundA)
	if code != http.StatusNotFound || errCode(out) != "RISK_GUARDRAIL_NOT_FOUND" {
		t.Fatalf("second delete = %d %v, want 404", code, out)
	}
}

func TestManualRestrictionRequiresGuardrailOverrideAndAuditsIt(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("status = ?", model.StatusExpired).Where("id = ?", f.licA.ID).Exec(f.ctx); err != nil {
		t.Fatalf("expire license: %v", err)
	}
	base := fmt.Sprintf(`{"action":"block_verify","reason":"manual check","duration_seconds":600%s}`, "")
	target := "/admin/licenses/" + f.licA.ID + "/risk/restrictions"
	code, out := f.call(h.CreateLicenseRestriction, http.MethodPost, target, base, nil, ginParam("id", f.licA.ID))
	if code != http.StatusConflict || errCode(out) != "RISK_GUARDRAIL_BLOCKED" {
		t.Fatalf("guarded manual restriction = %d %v, want 409", code, out)
	}
	var created int
	if err := f.s.DB.NewRaw(`SELECT count(*) FROM risk_restrictions WHERE subject_id = ?`, f.licA.ID).Scan(f.ctx, &created); err != nil {
		t.Fatalf("count restrictions: %v", err)
	}
	if created != 0 {
		t.Fatalf("blocked manual restriction was persisted")
	}

	override := fmt.Sprintf(`{"action":"block_verify","reason":"manual check","duration_seconds":600,"override_guardrail":true}`)
	code, out = f.call(h.CreateLicenseRestriction, http.MethodPost, target, override, nil, ginParam("id", f.licA.ID))
	if code != http.StatusCreated {
		t.Fatalf("overridden manual restriction = %d %v", code, out)
	}
	data := riskData(t, out)
	if data["guardrail_override"] != true {
		t.Fatalf("restriction guardrail_override = %#v, want true", data["guardrail_override"])
	}
	audit := waitRiskAudit(t, f, "risk_restriction", data["id"].(string), "risk_restriction_created")
	if audit.Changes["guardrail_override"] != true {
		t.Fatalf("audit changes = %#v, want guardrail_override true", audit.Changes)
	}
}

func TestRiskEscalationListAndResetRevokesAutomaticRestriction(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead, model.ScopeRiskWrite}}
	now := time.Now().UTC()
	policy := &model.RiskPolicy{
		Name: "Verify burst " + f.suffix, ScopeType: risk.ScopeProduct, ScopeID: f.prodA.ID,
		Enabled: true, Priority: 10, CreatedBy: "test",
	}
	version := &model.RiskPolicyVersion{
		Mode: risk.ModeAlert, Rules: []risk.Rule{{
			RuleKey: "license.verify_fail_burst", Subject: risk.SubjectLicense,
			Window: "5m", Severity: risk.SeverityHigh,
			Conditions: risk.Condition{All: []risk.Condition{{Field: "verify_failures", Op: "gte", Value: 2}}},
			Actions:    []string{risk.ActionNotify},
		}},
	}
	if err := f.s.CreateRiskPolicy(f.ctx, policy, version); err != nil {
		t.Fatalf("create policy fixture: %v", err)
	}
	state, err := f.s.AdvanceRiskEscalation(f.ctx, risk.SubjectLicense, f.licA.ID,
		"license.verify_fail_burst", risk.OperationVerify, policy.ID, version.ID, time.Hour, now)
	if err != nil {
		t.Fatalf("advance escalation: %v", err)
	}
	restriction := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: f.licA.ID, Action: risk.ActionBlockVerify,
		Reason: "risk rule license.verify_fail_burst", Source: "rule", PolicyID: policy.ID,
		PolicyVersionID: version.ID, ExpiresAt: now.Add(time.Hour),
	}
	if err := f.s.CreateRiskRestriction(f.ctx, restriction); err != nil {
		t.Fatalf("create auto restriction: %v", err)
	}
	state.ActiveRestrictionID = restriction.ID
	if err := f.s.UpdateRiskEscalationOutcome(f.ctx, state); err != nil {
		t.Fatalf("attach auto restriction: %v", err)
	}

	code, out := f.call(h.ListEscalations, http.MethodGet, "/admin/risk/escalations?product_id="+f.prodA.ID, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list escalations = %d %v", code, out)
	}
	list := riskData(t, out)
	items, _ := list["escalations"].([]any)
	if len(items) != 1 {
		t.Fatalf("escalations = %#v, want one", list["escalations"])
	}
	first, _ := items[0].(map[string]any)
	if first["rule_key"] != "license.verify_fail_burst" || first["operation"] != risk.OperationVerify || first["tier"] != float64(1) {
		t.Fatalf("escalation row = %#v", first)
	}

	body := fmt.Sprintf(`{"subject_type":"license","subject_id":%q,"rule_key":"license.verify_fail_burst","operation":"verify","reason":"reviewed","revoke_restriction":true}`, f.licA.ID)
	code, out = f.call(h.ResetEscalation, http.MethodPost, "/admin/risk/escalations/reset", body, boundA)
	if code != http.StatusOK {
		t.Fatalf("reset escalation = %d %v", code, out)
	}
	reset := riskData(t, out)
	if reset["reset"] != true || reset["restriction_revoked"] != true {
		t.Fatalf("reset result = %#v", reset)
	}
	var count int
	if err := f.s.DB.NewRaw(`SELECT count(*) FROM risk_escalation_states WHERE subject_id = ?`, f.licA.ID).Scan(f.ctx, &count); err != nil {
		t.Fatalf("count escalation states: %v", err)
	}
	if count != 0 {
		t.Fatalf("reset left %d escalation states", count)
	}
	revoked, err := f.s.FindRiskRestriction(f.ctx, restriction.ID)
	if err != nil {
		t.Fatalf("reload restriction: %v", err)
	}
	if revoked.Status != "revoked" {
		t.Fatalf("restriction status = %q, want revoked", revoked.Status)
	}
	waitRiskAudit(t, f, "risk_escalation", risk.SubjectLicense+":"+f.licA.ID+":license.verify_fail_burst:verify", "risk_escalation_reset")
}

func ginParam(key, value string) gin.Param {
	return gin.Param{Key: key, Value: value}
}
