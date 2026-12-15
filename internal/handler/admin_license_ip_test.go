package handler

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestAdminLicenseIPActivityAndEvents(t *testing.T) {
	f := newAPIFixture(t)
	record := func(licenseID, ip, action, outcome, reason string) {
		t.Helper()
		if err := f.s.RecordLicenseIPUsage(f.ctx, store.LicenseIPUsageInput{
			LicenseID: licenseID, Action: action, Outcome: outcome,
			ReasonCode: reason, IPAddress: ip, PeerIP: "198.51.100.200:54321",
			RecordEvent: true,
		}); err != nil {
			t.Fatalf("record IP usage: %v", err)
		}
	}
	record(f.licA.ID, "203.0.113.9", model.IPActionVerify, model.IPOutcomeAllowed, "")
	record(f.licA.ID, "203.0.113.9", model.IPActionVerify, model.IPOutcomeBlocked, "IP_NOT_ALLOWED")
	record(f.licA.ID, "2001:db8::7", model.IPActionUsage, model.IPOutcomeAllowed, "")
	record(f.licB.ID, "203.0.113.9", model.IPActionVerify, model.IPOutcomeAllowed, "")

	h := &AdminHandler{Store: f.s}
	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}

	activityURL := "/admin/licenses/" + f.licA.ID + "/ip-activity"
	code, out := f.call(h.ListLicenseIPActivity, http.MethodGet, activityURL, "", bound,
		gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusOK {
		t.Fatalf("list IP activity = %d %v", code, out)
	}
	data := out["data"].(map[string]any)
	if data["total"] != float64(2) {
		t.Fatalf("IP activity total = %v, want 2", data["total"])
	}
	items := data["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("IP activity items = %v, want 2", items)
	}

	code, out = f.call(h.ListLicenseIPActivity, http.MethodGet,
		"/admin/licenses/"+f.licB.ID+"/ip-activity", "", bound,
		gin.Param{Key: "id", Value: f.licB.ID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product IP activity = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}

	eventsURL := "/admin/licenses/" + f.licA.ID + "/ip-events?ip=203.0.113.9&outcome=blocked"
	code, out = f.call(h.ListLicenseIPEvents, http.MethodGet, eventsURL, "", bound,
		gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusOK {
		t.Fatalf("list IP events = %d %v", code, out)
	}
	data = out["data"].(map[string]any)
	if data["total"] != float64(1) {
		t.Fatalf("blocked IP event total = %v, want 1", data["total"])
	}
	event := data["items"].([]any)[0].(map[string]any)
	if event["reason_code"] != "IP_NOT_ALLOWED" || event["peer_ip"] != "198.51.100.200" {
		t.Fatalf("blocked IP event = %v", event)
	}

	code, out = f.call(h.ListLicenseIPEvents, http.MethodGet,
		"/admin/licenses/"+f.licA.ID+"/ip-events?ip=not-an-ip", "", nil,
		gin.Param{Key: "id", Value: f.licA.ID})
	if code != http.StatusBadRequest || errCode(out) != "INVALID_IP" {
		t.Fatalf("invalid IP filter = %d %v, want 400 INVALID_IP", code, out)
	}
}
