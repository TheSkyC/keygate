package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/middleware"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
)

func newRiskHandlerForTest(f *apiFixture) *AdminRiskHandler {
	rs := service.NewRiskService(service.RiskServiceConfig{
		Store: f.s, Enabled: true, DefaultMode: risk.ModeObserve,
		HalfLife: 24 * time.Hour, RefreshInterval: time.Hour, MaxContextBytes: 4096,
	})
	if err := rs.RefreshCache(context.Background()); err != nil {
		f.t.Fatalf("refresh risk cache: %v", err)
	}
	return &AdminRiskHandler{Store: f.s, Risk: rs}
}

func riskData(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	data, ok := out["data"].(map[string]any)
	if !ok {
		t.Fatalf("missing data object: %v", out)
	}
	return data
}

func riskCall(f *apiFixture, fn gin.HandlerFunc, method, target, body string, key *model.APIKey, headers map[string]string, params ...gin.Param) (*httptest.ResponseRecorder, map[string]any) {
	f.t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, target, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		c.Request.Header.Set(k, v)
	}
	c.Params = params
	if key != nil {
		c.Set("api_key", key)
		c.Set("auth_type", "api_key")
	} else {
		c.Set("auth_type", "session")
		c.Set("is_admin", true)
		c.Set("is_system_admin", true)
		c.Set("admin_role", model.AdminRoleSystem)
	}
	fn(c)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func seedRiskEvent(t *testing.T, f *apiFixture, licenseID, productID, id, ruleKey, ip string) *model.RiskEvent {
	t.Helper()
	now := time.Now().UTC()
	ev := &model.RiskEvent{
		ID: id, LicenseID: licenseID, ProductID: productID, IPAddress: ip,
		RuleKey: ruleKey, Category: "ip", Severity: risk.SeverityHigh,
		Status: "open", Decision: risk.DecisionObserve, ScoreDelta: 20,
		ReasonCode: "rule:" + ruleKey, Context: map[string]any{"sample": true},
		DedupeKey: "test:" + id, Occurrences: 1, FirstSeenAt: now, LastSeenAt: now,
		CreatedAt: now, UpdatedAt: now,
	}
	if _, err := f.s.DB.NewInsert().Model(ev).Exec(f.ctx); err != nil {
		t.Fatalf("seed risk event: %v", err)
	}
	return ev
}

func waitRiskAudit(t *testing.T, f *apiFixture, entity, entityID, action string) *model.AuditLog {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var a model.AuditLog
		err := f.s.DB.NewSelect().Model(&a).
			Where("entity = ? AND entity_id = ? AND action = ?", entity, entityID, action).
			OrderExpr("created_at DESC").Limit(1).Scan(f.ctx)
		if err == nil {
			return &a
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("load audit: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("audit %s/%s/%s was not written", entity, entityID, action)
	return nil
}

func TestRiskOverviewUsesArraysForEmptyCollections(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead}}

	code, out := f.call(h.Overview, http.MethodGet, "/admin/risk/overview", "", bound)
	if code != http.StatusOK {
		t.Fatalf("overview = %d %v", code, out)
	}
	data := riskData(t, out)
	for _, key := range []string{"trend", "top_licenses", "top_ips", "top_rules", "recent_events"} {
		items, ok := data[key].([]any)
		if !ok {
			t.Fatalf("overview %s = %T %#v, want JSON array", key, data[key], data[key])
		}
		if len(items) != 0 {
			t.Fatalf("overview %s = %#v, want empty array", key, items)
		}
	}
}

func TestRiskPolicyVersionsScopesAndValidation(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskPolicyWrite, model.ScopeRiskRead}}
	boundB := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeRiskRead}}

	createBody := fmt.Sprintf(`{
		"name":"Risk policy %s",
		"description":"test policy",
		"scope_type":"product",
		"scope_id":%q,
		"enabled":true,
		"priority":10,
		"mode":"observe",
		"rules":[{
			"rule_key":"license.distinct_ips",
			"conditions":{"all":[{"field":"distinct_ips","op":"gte","value":2}]},
			"severity":"medium",
			"score_delta":10,
			"actions":["create_event"]
		}],
		"note":"initial observation"
	}`, f.suffix, f.prodA.ID)
	code, out := f.call(h.CreatePolicy, http.MethodPost, "/admin/risk/policies", createBody, boundA)
	if code != http.StatusCreated {
		t.Fatalf("create policy = %d %v", code, out)
	}
	policy := riskData(t, out)
	id, _ := policy["id"].(string)
	if id == "" {
		t.Fatalf("policy id missing: %v", policy)
	}
	version, _ := policy["active_version"].(map[string]any)
	if version["mode"] != "observe" || version["version"] != float64(1) {
		t.Fatalf("initial version = %v", version)
	}

	updateBody := `{
		"mode":"alert",
		"note":"promote to alert",
		"rules":[{
			"rule_key":"license.distinct_ips",
			"conditions":{"all":[{"field":"distinct_ips","op":"gte","value":3}]},
			"severity":"high",
			"score_delta":25,
			"actions":["notify"]
		}]
	}`
	code, out = f.call(h.UpdatePolicy, http.MethodPatch, "/admin/risk/policies/"+id, updateBody, boundA,
		gin.Param{Key: "id", Value: id})
	if code != http.StatusOK {
		t.Fatalf("update policy = %d %v", code, out)
	}
	updated := riskData(t, out)
	version, _ = updated["active_version"].(map[string]any)
	if version["mode"] != "alert" || version["version"] != float64(2) {
		t.Fatalf("updated version = %v", version)
	}
	audit := waitRiskAudit(t, f, "risk_policy", id, "risk_policy_updated")
	if audit.ProductID != f.prodA.ID || audit.Changes["checksum"] == "" {
		t.Fatalf("policy audit = %+v", audit)
	}

	code, out = f.call(h.ListPolicies, http.MethodGet, "/admin/risk/policies?sort=name&order=asc", "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list policies = %d %v", code, out)
	}
	listed := riskData(t, out)
	rows, _ := listed["policies"].([]any)
	found := false
	for _, row := range rows {
		rowMap, _ := row.(map[string]any)
		if rowMap["id"] == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("created policy missing from list: %v", listed)
	}
	if _, ok := listed["limit"]; !ok {
		t.Fatalf("policy list did not use the shared pagination envelope: %v", listed)
	}

	code, out = f.call(h.ListPolicies, http.MethodGet, "/admin/risk/policies?product_id="+f.prodB.ID, "", boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product policy list = %d %v", code, out)
	}
	code, out = f.call(h.GetPolicy, http.MethodGet, "/admin/risk/policies/"+id, "", boundB,
		gin.Param{Key: "id", Value: id})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product policy detail = %d %v", code, out)
	}

	badRule := `{"name":"bad","scope_type":"product","scope_id":"` + f.prodA.ID + `","mode":"observe","rules":[{"rule_key":"raw.sql","conditions":{"all":[]}}]}`
	code, out = f.call(h.CreatePolicy, http.MethodPost, "/admin/risk/policies", badRule, boundA)
	if code != http.StatusBadRequest || errCode(out) != "INVALID_RISK_RULE" {
		t.Fatalf("invalid policy = %d %v, want 400 INVALID_RISK_RULE", code, out)
	}
}

func TestRiskEventCaseAndRestrictionWorkflow(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskWrite, model.ScopeRiskRead}}
	boundB := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeRiskWrite, model.ScopeRiskRead}}
	evID := "ev_" + f.suffix + "_a"
	ev := seedRiskEvent(t, f, f.licA.ID, f.prodA.ID, evID, "license.distinct_ips", "203.0.113.9")

	code, out := f.call(h.GetEvent, http.MethodGet, "/admin/risk/events/"+ev.ID, "", boundB,
		gin.Param{Key: "id", Value: evID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product event = %d %v", code, out)
	}
	code, out = f.call(h.DismissEvent, http.MethodPost, "/admin/risk/events/"+evID+"/dismiss", `{}`, boundA,
		gin.Param{Key: "id", Value: evID})
	if code != http.StatusBadRequest {
		t.Fatalf("dismiss without reason = %d %v, want 400", code, out)
	}
	code, out = f.call(h.AckEvent, http.MethodPost, "/admin/risk/events/"+evID+"/ack", `{}`, boundA,
		gin.Param{Key: "id", Value: evID})
	if code != http.StatusOK || riskData(t, out)["status"] != "acknowledged" {
		t.Fatalf("ack event = %d %v", code, out)
	}
	code, out = f.call(h.ResolveEvent, http.MethodPost, "/admin/risk/events/"+evID+"/resolve",
		`{"reason":"verified by support"}`, boundA, gin.Param{Key: "id", Value: evID})
	if code != http.StatusOK || riskData(t, out)["status"] != "resolved" {
		t.Fatalf("resolve event = %d %v", code, out)
	}
	audit := waitRiskAudit(t, f, "risk_event", evID, "risk_event_resolved")
	if audit.Changes["reason"] != "verified by support" {
		t.Fatalf("event audit = %+v", audit)
	}

	caseBody := fmt.Sprintf(`{"subject_type":"license","subject_id":%q,"title":"Investigate license","severity":"high","event_ids":[%q]}`,
		f.licA.ID, evID)
	code, out = f.call(h.CreateCase, http.MethodPost, "/admin/risk/cases", caseBody, boundA)
	if code != http.StatusCreated {
		t.Fatalf("create case = %d %v", code, out)
	}
	caseID, _ := riskData(t, out)["id"].(string)
	code, out = f.call(h.GetCase, http.MethodGet, "/admin/risk/cases/"+caseID, "", boundA,
		gin.Param{Key: "id", Value: caseID})
	if code != http.StatusOK {
		t.Fatalf("get case = %d %v", code, out)
	}
	caseData := riskData(t, out)
	if events, _ := caseData["events"].([]any); len(events) != 1 {
		t.Fatalf("case events = %v", caseData["events"])
	}
	code, out = f.call(h.AddCaseNote, http.MethodPost, "/admin/risk/cases/"+caseID+"/notes",
		`{"body":"support reviewed the evidence"}`, boundA, gin.Param{Key: "id", Value: caseID})
	if code != http.StatusCreated {
		t.Fatalf("add note = %d %v", code, out)
	}
	code, out = f.call(h.UpdateCase, http.MethodPatch, "/admin/risk/cases/"+caseID,
		`{"status":"closed"}`, boundA, gin.Param{Key: "id", Value: caseID})
	if code != http.StatusBadRequest {
		t.Fatalf("close without resolution = %d %v, want 400", code, out)
	}
	code, out = f.call(h.UpdateCase, http.MethodPatch, "/admin/risk/cases/"+caseID,
		`{"status":"closed","resolution":"confirmed policy calibration"}`, boundA, gin.Param{Key: "id", Value: caseID})
	if code != http.StatusOK || riskData(t, out)["status"] != "closed" {
		t.Fatalf("close case = %d %v", code, out)
	}

	restrictionBody := `{"action":"block_verify","reason":"suspicious burst","duration_seconds":3600}`
	code, out = f.call(h.CreateLicenseRestriction, http.MethodPost, "/admin/licenses/"+f.licA.ID+"/risk/restrictions",
		restrictionBody, boundA, gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusCreated {
		t.Fatalf("create license restriction = %d %v", code, out)
	}
	restriction := riskData(t, out)
	restrictionID, _ := restriction["id"].(string)
	if restriction["subject_type"] != "license" || restriction["subject_id"] != f.licA.ID {
		t.Fatalf("restriction subject = %v", restriction)
	}
	code, out = f.call(h.CreateLicenseRestriction, http.MethodPost, "/admin/licenses/"+f.licA.ID+"/risk/restrictions",
		restrictionBody, boundA, gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusConflict || errCode(out) != "RISK_RESTRICTION_CONFLICT" {
		t.Fatalf("duplicate restriction = %d %v", code, out)
	}
	code, out = f.call(h.CreateLicenseRestriction, http.MethodPost, "/admin/licenses/"+f.licA.ID+"/risk/restrictions",
		restrictionBody, boundB, gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product restriction = %d %v", code, out)
	}
	revokeBody := `{"reason":"cleared after review"}`
	code, out = f.call(h.RevokeLicenseRestriction, http.MethodDelete,
		"/admin/licenses/"+f.licA.ID+"/risk/restrictions/"+restrictionID, revokeBody, boundA,
		gin.Param{Key: "id", Value: f.licA.ID}, gin.Param{Key: "restriction_id", Value: restrictionID})
	if code != http.StatusOK || riskData(t, out)["status"] != "revoked" {
		t.Fatalf("revoke license restriction = %d %v", code, out)
	}
	code, out = f.call(h.RevokeLicenseRestriction, http.MethodDelete,
		"/admin/licenses/"+f.licA.ID+"/risk/restrictions/"+restrictionID, revokeBody, boundA,
		gin.Param{Key: "id", Value: f.licA.ID}, gin.Param{Key: "restriction_id", Value: restrictionID})
	if code != http.StatusConflict || errCode(out) != "RISK_RESTRICTION_INACTIVE" {
		t.Fatalf("revoke inactive restriction = %d %v", code, out)
	}
}

func TestRiskIPDeviceProfilesLabelsAndActions(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskWrite, model.ScopeRiskRead, model.ScopeRiskPolicyWrite}}
	boundB := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeRiskRead}}
	ipSum := sha256.Sum256([]byte(f.prodA.ID))
	ip := fmt.Sprintf("198.18.%d.%d", int(ipSum[0])%254+1, int(ipSum[1])%254+1)
	for _, lic := range []*model.License{f.licA, f.licB} {
		if err := f.s.RecordLicenseIPUsage(f.ctx, store.LicenseIPUsageInput{
			LicenseID: lic.ID, Action: model.IPActionVerify, Outcome: model.IPOutcomeAllowed,
			IPAddress: ip, RecordEvent: false,
		}); err != nil {
			t.Fatalf("seed license IP usage: %v", err)
		}
	}

	code, out := f.call(h.GetIPProfile, http.MethodGet, "/admin/risk/ips/"+ip, "", nil,
		gin.Param{Key: "ip", Value: ip})
	if code != http.StatusOK {
		t.Fatalf("global IP profile = %d %v", code, out)
	}
	if got := riskData(t, out)["profile"].(map[string]any)["license_count"]; got != float64(2) {
		t.Fatalf("global IP license_count = %v, want 2", got)
	}
	code, out = f.call(h.GetIPProfile, http.MethodGet, "/admin/risk/ips/"+ip, "", boundA,
		gin.Param{Key: "ip", Value: ip})
	if code != http.StatusOK {
		t.Fatalf("product IP profile = %d %v", code, out)
	}
	if got := riskData(t, out)["profile"].(map[string]any)["license_count"]; got != float64(1) {
		t.Fatalf("product IP license_count = %v, want 1", got)
	}

	actionBody := `{"action":"block_verify","reason":"manual IP review","duration_seconds":600}`
	code, out = f.call(h.CreateIPAction, http.MethodPost, "/admin/risk/ips/"+ip+"/actions", actionBody, boundA,
		gin.Param{Key: "ip", Value: ip})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound-key IP action = %d %v", code, out)
	}
	code, out = f.call(h.CreateIPAction, http.MethodPost, "/admin/risk/ips/"+ip+"/actions", actionBody, nil,
		gin.Param{Key: "ip", Value: ip})
	if code != http.StatusCreated {
		t.Fatalf("global IP action = %d %v", code, out)
	}
	ipRestrictionID, _ := riskData(t, out)["id"].(string)
	code, out = f.call(h.RevokeRestriction, http.MethodDelete, "/admin/risk/restrictions/"+ipRestrictionID,
		`{"reason":"false positive"}`, nil, gin.Param{Key: "id", Value: ipRestrictionID})
	if code != http.StatusOK || riskData(t, out)["status"] != "revoked" {
		t.Fatalf("revoke IP restriction = %d %v", code, out)
	}

	deviceRef := "device-" + f.suffix
	deviceBody := `{"action":"block_seat_claim","reason":"device investigation","duration_seconds":600}`
	code, out = f.call(h.CreateDeviceAction, http.MethodPost, "/admin/risk/devices/"+deviceRef+"/actions",
		deviceBody, boundA, gin.Param{Key: "ref", Value: deviceRef})
	if code != http.StatusCreated {
		t.Fatalf("device action = %d %v", code, out)
	}
	if got := riskData(t, out)["subject_id"]; got != f.prodA.ID+":"+deviceRef {
		t.Fatalf("device restriction subject = %v", got)
	}
	code, out = f.call(h.GetDeviceProfile, http.MethodGet, "/admin/risk/devices/"+deviceRef, "", boundA,
		gin.Param{Key: "ref", Value: deviceRef})
	if code != http.StatusOK {
		t.Fatalf("device profile = %d %v", code, out)
	}
	code, out = f.call(h.GetDeviceProfile, http.MethodGet,
		"/admin/risk/devices/"+deviceRef+"?product_id="+f.prodB.ID, "", boundA,
		gin.Param{Key: "ref", Value: deviceRef})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product device profile = %d %v", code, out)
	}

	labelBody := fmt.Sprintf(`{"scope_type":"product","scope_id":%q,"label":"shared_nat","cidr":"203.0.113.0/24","note":"office NAT"}`, f.prodA.ID)
	code, out = f.call(h.CreateNetworkLabel, http.MethodPost, "/admin/risk/network-labels", labelBody, boundA)
	if code != http.StatusCreated {
		t.Fatalf("create network label = %d %v", code, out)
	}
	labelID, _ := riskData(t, out)["id"].(string)
	if riskData(t, out)["cidr"] != "203.0.113.0/24" {
		t.Fatalf("normalized label = %v", out)
	}
	code, out = f.call(h.CreateNetworkLabel, http.MethodPost, "/admin/risk/network-labels", labelBody, boundA)
	if code != http.StatusConflict || errCode(out) != "RISK_LABEL_CONFLICT" {
		t.Fatalf("duplicate network label = %d %v", code, out)
	}
	systemLabel := `{"scope_type":"system","scope_id":"","label":"watch","cidr":"198.51.100.1"}`
	code, out = f.call(h.CreateNetworkLabel, http.MethodPost, "/admin/risk/network-labels", systemLabel, boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound-key system label = %d %v", code, out)
	}
	code, out = f.call(h.ListNetworkLabels, http.MethodGet, "/admin/risk/network-labels", "", boundB)
	if code != http.StatusOK {
		t.Fatalf("list labels as product B = %d %v", code, out)
	}
	for _, row := range riskData(t, out)["labels"].([]any) {
		if row.(map[string]any)["id"] == labelID {
			t.Fatalf("product A label leaked to product B: %v", out)
		}
	}
	code, out = f.call(h.UpdateNetworkLabel, http.MethodPatch, "/admin/risk/network-labels/"+labelID,
		`{"note":"updated NAT description"}`, boundA, gin.Param{Key: "id", Value: labelID})
	if code != http.StatusOK || riskData(t, out)["note"] != "updated NAT description" {
		t.Fatalf("update network label = %d %v", code, out)
	}
	code, out = f.call(h.DeleteNetworkLabel, http.MethodDelete, "/admin/risk/network-labels/"+labelID, "", boundA,
		gin.Param{Key: "id", Value: labelID})
	if code != http.StatusNoContent {
		t.Fatalf("delete network label = %d %v", code, out)
	}
	waitRiskAudit(t, f, "risk_network_label", labelID, "risk_network_label_deleted")
}

func TestRiskCustomSignalValidationIdempotencyAndAssessment(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskPolicyWrite, model.ScopeRiskSignalWrite}}

	policyBody := fmt.Sprintf(`{
		"name":"Custom signal policy %s","scope_type":"product","scope_id":%q,
		"enabled":true,"mode":"alert",
		"rules":[{
			"rule_key":"custom.payment_risk","subject":"license","window":"15m",
			"conditions":{"all":[{"field":"signal_value","op":"gte","value":0.8}]},
			"severity":"high","score_delta":30,"actions":["notify"]
		}]
	}`, f.suffix, f.prodA.ID)
	code, out := f.call(h.CreatePolicy, http.MethodPost, "/admin/risk/policies", policyBody, boundA)
	if code != http.StatusCreated {
		t.Fatalf("create custom policy = %d %v", code, out)
	}

	payload := fmt.Sprintf(`{"subject_type":"license","subject_id":%q,"signal_type":"custom.payment_risk","value":0.92,"severity":"high","context":{"provider":"internal-risk-service","score_band":"red"}}`, f.licA.ID)
	code, out = f.call(h.CreateSignal, http.MethodPost, "/admin/risk/signals", payload, boundA)
	if code != http.StatusBadRequest || errCode(out) != "IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("signal without idempotency = %d %v", code, out)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("api_key", boundA)
		c.Set("user_id", "apikey:test")
		c.Next()
	})
	r.POST("/api/v1/admin/risk/signals", middleware.Idempotency(f.s), h.CreateSignal)
	send := func(body, key string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/risk/signals", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	idemKey := "risk-signal-" + f.suffix
	firstCode, firstBody := send(payload, idemKey)
	if firstCode != http.StatusCreated {
		t.Fatalf("first signal = %d %s", firstCode, firstBody)
	}
	secondCode, secondBody := send(payload, idemKey)
	if secondCode != http.StatusCreated || secondBody != firstBody {
		t.Fatalf("idempotent replay = %d %s, want %s", secondCode, secondBody, firstBody)
	}
	signals, _, err := f.s.ListRiskSignals(f.ctx, store.RiskSignalFilter{
		ProductID: f.prodA.ID, LicenseID: f.licA.ID, SignalType: "custom.payment_risk", Limit: 20,
	})
	if err != nil {
		t.Fatalf("list signals: %v", err)
	}
	sourceSignals := 0
	for _, sig := range signals {
		if strings.HasPrefix(sig.DedupeKey, "idem:") {
			sourceSignals++
		}
	}
	if sourceSignals != 1 {
		t.Fatalf("idempotent signal stored %d source rows, want 1", sourceSignals)
	}
	events, eventTotal, err := f.s.ListRiskEvents(f.ctx, store.RiskEventFilter{
		ProductID: f.prodA.ID, LicenseID: f.licA.ID, RuleKey: "custom.payment_risk", Limit: 10,
	})
	if err != nil {
		t.Fatalf("list signal events: %v", err)
	}
	if eventTotal != 1 || events[0].Decision != risk.DecisionNotify {
		t.Fatalf("signal assessment events = %d %+v", eventTotal, events)
	}

	badContext := fmt.Sprintf(`{"subject_type":"license","subject_id":%q,"signal_type":"custom.payment_risk","value":0.9,"severity":"high","context":{"user_email":"person@example.com"}}`, f.licA.ID)
	w, out := riskCall(f, h.CreateSignal, http.MethodPost, "/admin/risk/signals", badContext, boundA,
		map[string]string{"Idempotency-Key": "bad-context-" + f.suffix})
	if w.Code != http.StatusBadRequest || errCode(out) != "INVALID_RISK_SIGNAL" {
		t.Fatalf("email context = %d %v", w.Code, out)
	}
	secretContext := fmt.Sprintf(`{"subject_type":"license","subject_id":%q,"signal_type":"custom.payment_risk","value":0.9,"severity":"high","context":{"access_token":"not-allowed"}}`, f.licA.ID)
	w, out = riskCall(f, h.CreateSignal, http.MethodPost, "/admin/risk/signals", secretContext, boundA,
		map[string]string{"Idempotency-Key": "secret-context-" + f.suffix})
	if w.Code != http.StatusBadRequest || errCode(out) != "INVALID_RISK_SIGNAL" {
		t.Fatalf("secret context = %d %v", w.Code, out)
	}
	code, out = f.call(h.CreateSignal, http.MethodPost, "/admin/risk/signals", `{"subject_type":"license","subject_id":"`+f.licA.ID+`","signal_type":"license.distinct_ips","severity":"high"}`, boundA)
	if code != http.StatusBadRequest {
		t.Fatalf("non-custom signal = %d %v, want 400", code, out)
	}
}

func TestRiskExportHonoursScopeAndOmitsSecrets(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead, model.ScopeRiskExport}}
	evA := seedRiskEvent(t, f, f.licA.ID, f.prodA.ID, "ev_"+f.suffix+"_export_a", "license.distinct_ips", "203.0.113.88")
	evB := seedRiskEvent(t, f, f.licB.ID, f.prodB.ID, "ev_"+f.suffix+"_export_b", "license.distinct_ips", "203.0.113.89")

	w, _ := riskCall(f, h.ExportRiskEvents, http.MethodGet, "/admin/risk/export?format=json", "", boundA, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("export = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, evA.ID) {
		t.Fatalf("export missing product A event: %s", body)
	}
	if strings.Contains(body, evB.ID) || strings.Contains(body, f.licB.ID) {
		t.Fatalf("export leaked product B event: %s", body)
	}
	for _, secret := range []string{f.licA.LicenseKey, f.licA.Email, f.licB.LicenseKey, f.licB.Email} {
		if secret != "" && strings.Contains(body, secret) {
			t.Fatalf("export leaked secret %q: %s", secret, body)
		}
	}
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(rows) != 1 || rows[0]["id"] != evA.ID {
		t.Fatalf("export rows = %v", rows)
	}

	waitRiskAudit(t, f, "risk_event", "export", "risk_events_exported")
	code, out := f.call(h.ExportRiskEvents, http.MethodGet, "/admin/risk/export?format=json&product_id="+f.prodB.ID,
		"", boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product export = %d %v", code, out)
	}
}
