package handler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
)

func TestDeviceTransferPolicyAPIAndProductIsolation(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead, model.ScopeRiskPolicyWrite}}

	code, out := f.call(h.ListDeviceTransferPolicies, http.MethodGet,
		"/admin/risk/device-transfer-policies?product_id="+f.prodA.ID, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list policies = %d %v", code, out)
	}
	data := riskData(t, out)
	if _, ok := data["policies"].([]any); !ok {
		t.Fatalf("initial policies = %#v, want array", data["policies"])
	}

	bodyB := fmt.Sprintf(`{"scope_type":"product","scope_id":%q,"allow_transfer":false,"cooldown_seconds":0,"quota_limit":0,"quota_window_minutes":60,"over_limit_action":"deny"}`, f.prodB.ID)
	code, out = f.call(h.UpsertDeviceTransferPolicy, http.MethodPut, "/admin/risk/device-transfer-policies", bodyB, boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product upsert = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}

	bodyA := fmt.Sprintf(`{"scope_type":"product","scope_id":%q,"allow_transfer":true,"cooldown_seconds":120,"quota_limit":2,"quota_window_minutes":1440,"over_limit_action":"review"}`, f.prodA.ID)
	code, out = f.call(h.UpsertDeviceTransferPolicy, http.MethodPut, "/admin/risk/device-transfer-policies", bodyA, boundA)
	if code != http.StatusOK {
		t.Fatalf("upsert product policy = %d %v", code, out)
	}
	saved := riskData(t, out)
	if saved["allow_transfer"] != true || saved["cooldown_seconds"] != float64(120) ||
		saved["quota_limit"] != float64(2) || saved["over_limit_action"] != "review" {
		t.Fatalf("saved policy = %#v", saved)
	}
	waitRiskAudit(t, f, "device_transfer_policy", "product:"+f.prodA.ID, "device_transfer_policy_updated")

	code, out = f.call(h.ListDeviceTransferPolicies, http.MethodGet,
		"/admin/risk/device-transfer-policies?product_id="+f.prodA.ID, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list product policies = %d %v", code, out)
	}
	data = riskData(t, out)
	policies, _ := data["policies"].([]any)
	found := false
	for _, raw := range policies {
		row, _ := raw.(map[string]any)
		if row["scope_type"] == "product" && row["scope_id"] == f.prodA.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("product policies = %#v, missing product %s", data["policies"], f.prodA.ID)
	}
	effective, _ := data["effective"].(map[string]any)
	if effective["cooldown_seconds"] != float64(120) || effective["quota_limit"] != float64(2) {
		t.Fatalf("effective product policy = %#v", effective)
	}

	code, out = f.call(h.DeleteDeviceTransferPolicy, http.MethodDelete,
		"/admin/risk/device-transfer-policies?scope_type=product&scope_id="+f.prodA.ID, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("delete policy = %d %v", code, out)
	}
	waitRiskAudit(t, f, "device_transfer_policy", "product:"+f.prodA.ID, "device_transfer_policy_deleted")
}

func TestDeviceTransferListHonoursProductScope(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead}}
	now := time.Now().UTC()
	seed := func(licenseID, productID, deviceRef string) {
		t.Helper()
		ev := &model.DeviceTransferEvent{
			ID: store.NewID(), LicenseID: licenseID, ProductID: productID,
			DeviceRef: deviceRef, IPAddress: "198.51.100.77",
			Decision: model.DeviceTransferDecisionAllowed, ReasonCode: "allowed",
			PolicyScopeType: risk.ScopeSystem, CreatedAt: now,
		}
		if _, err := f.s.DB.NewInsert().Model(ev).Exec(f.ctx); err != nil {
			t.Fatalf("seed transfer event: %v", err)
		}
	}
	seed(f.licA.ID, f.prodA.ID, model.DeviceSeatReference("api-transfer-a"))
	seed(f.licB.ID, f.prodB.ID, model.DeviceSeatReference("api-transfer-b"))

	code, out := f.call(h.ListDeviceTransfers, http.MethodGet, "/admin/risk/device-transfers", "", boundA)
	if code != http.StatusOK {
		t.Fatalf("list transfers = %d %v", code, out)
	}
	data := riskData(t, out)
	rows, _ := data["transfers"].([]any)
	if len(rows) != 1 || data["total"] != float64(1) {
		t.Fatalf("bound transfers = %#v total=%#v, want one", data["transfers"], data["total"])
	}
	row, _ := rows[0].(map[string]any)
	if row["product_id"] != f.prodA.ID || row["license_id"] != f.licA.ID {
		t.Fatalf("bound transfer row = %#v", row)
	}
}

func TestDeviceTransferCooldownSetsRetryAfterHeader(t *testing.T) {
	f := newAPIFixture(t)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	svc := service.NewLicenseService(f.s, privateKey, slog.Default(), nil, nil)
	if _, err := svc.Activate(context.Background(), service.ActivateInput{
		LicenseKey: f.licA.LicenseKey, Identifier: "api-cooldown-device", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("activate device: %v", err)
	}
	if _, err := f.s.UpsertDeviceTransferPolicy(context.Background(), &model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: f.licA.ID, AllowTransfer: true,
		CooldownSeconds: 3600, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	}); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	if err := svc.Deactivate(context.Background(), service.DeactivateInput{
		LicenseKey: f.licA.LicenseKey, Identifier: "api-cooldown-device",
	}); err != nil {
		t.Fatalf("first deactivate: %v", err)
	}
	if _, err := svc.Activate(context.Background(), service.ActivateInput{
		LicenseKey: f.licA.LicenseKey, Identifier: "api-cooldown-device", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("reactivate device: %v", err)
	}

	h := NewLicenseHandler(svc)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	body := fmt.Sprintf(`{"license_key":%q,"identifier":"api-cooldown-device"}`, f.licA.LicenseKey)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/license/deactivate", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.RemoteAddr = "198.51.100.88:43210"
	h.Deactivate(c)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("cooldown deactivate = %d %s, want 429", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatalf("cooldown response omitted Retry-After: %s", w.Body.String())
	}
	var env struct {
		Error struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if env.Error.Code != "DEVICE_TRANSFER_COOLDOWN" {
		t.Fatalf("error code = %q, body=%s", env.Error.Code, w.Body.String())
	}
	if retry, ok := env.Error.Details["retry_after"].(float64); !ok || retry < 1 || retry > 3600 {
		t.Fatalf("retry_after = %#v", env.Error.Details["retry_after"])
	}
}
