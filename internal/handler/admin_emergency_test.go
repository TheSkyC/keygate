package handler

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/tabloy/keygate/internal/emergency"
	"github.com/tabloy/keygate/internal/service"
)

func clearEmergencyOperationForHandler(t *testing.T, f *apiFixture, operation string) {
	t.Helper()
	if _, err := f.s.DB.NewRaw(`UPDATE emergency_switches
		SET revoked_at = now(), revoked_reason = 'test cleanup', updated_at = now()
		WHERE operation = ? AND revoked_at IS NULL`, operation).Exec(context.Background()); err != nil {
		t.Fatalf("clear emergency operation %s: %v", operation, err)
	}
}

func TestEmergencySwitchRequiresConfirmationAndIsAudited(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	h.Emergency = service.NewEmergencyService(f.s, nil)

	body := `{"operation":"verify","reason":"upstream incident","duration_minutes":15,"confirm":false}`
	code, out := f.call(h.ActivateEmergencySwitch, http.MethodPost, "/admin/risk/emergency-switches", body, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("unconfirmed switch = %d %v, want 400", code, out)
	}

	body = `{"operation":"verify","reason":"upstream incident","duration_minutes":15,"confirm":true}`
	code, out = f.call(h.ActivateEmergencySwitch, http.MethodPost, "/admin/risk/emergency-switches", body, nil)
	if code != http.StatusCreated {
		t.Fatalf("activate switch = %d %v", code, out)
	}
	created := riskData(t, out)
	id, _ := created["id"].(string)
	if id == "" || created["status"] != "active" || created["operation"] != emergency.OperationVerify {
		t.Fatalf("created switch = %#v", created)
	}
	audit := waitRiskAudit(t, f, "emergency_switch", id, "emergency_switch_activated")
	if audit.Changes["operation"] != emergency.OperationVerify || audit.Changes["reason"] != "upstream incident" {
		t.Fatalf("audit = %#v", audit.Changes)
	}

	code, out = f.call(h.ActivateEmergencySwitch, http.MethodPost, "/admin/risk/emergency-switches", body, nil)
	if code != http.StatusConflict || errCode(out) != "EMERGENCY_SWITCH_ACTIVE" {
		t.Fatalf("overlapping switch = %d %v, want 409", code, out)
	}

	code, out = f.call(h.ListEmergencySwitches, http.MethodGet,
		"/admin/risk/emergency-switches?operation=verify&active_only=true", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list switches = %d %v", code, out)
	}
	listed := riskData(t, out)
	rows, _ := listed["switches"].([]any)
	found := false
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row["id"] == id && row["status"] == "active" {
			found = true
		}
	}
	if !found {
		t.Fatalf("created switch missing from active list: %#v", listed["switches"])
	}

	revokeBody := `{"reason":"incident resolved"}`
	code, out = f.call(h.RevokeEmergencySwitch, http.MethodPost,
		"/admin/risk/emergency-switches/"+id+"/revoke", revokeBody, nil,
		ginParam("id", id))
	if code != http.StatusOK {
		t.Fatalf("revoke switch = %d %v", code, out)
	}
	revoked := riskData(t, out)
	if revoked["status"] != "revoked" || revoked["revoked_reason"] != "incident resolved" {
		t.Fatalf("revoked switch = %#v", revoked)
	}
	waitRiskAudit(t, f, "emergency_switch", id, "emergency_switch_revoked")

	code, out = f.call(h.ListEmergencySwitches, http.MethodGet,
		"/admin/risk/emergency-switches?operation=verify&active_only=true", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list after revoke = %d %v", code, out)
	}
	listed = riskData(t, out)
	rows, _ = listed["switches"].([]any)
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row["id"] == id {
			t.Fatalf("revoked switch still listed active: %#v", row)
		}
	}
}

func TestEmergencySwitchValidation(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	h.Emergency = service.NewEmergencyService(f.s, nil)
	for _, body := range []string{
		`{"operation":"bogus","reason":"x","duration_minutes":10,"confirm":true}`,
		`{"operation":"verify","reason":"","duration_minutes":10,"confirm":true}`,
		`{"operation":"verify","reason":"x","duration_minutes":0,"confirm":true}`,
		`{"operation":"verify","reason":"x","duration_minutes":1441,"confirm":true}`,
		fmt.Sprintf(`{"operation":"verify","reason":%q,"duration_minutes":10,"confirm":true}`, string(make([]byte, maxRiskReasonRunes+1))),
	} {
		code, out := f.call(h.ActivateEmergencySwitch, http.MethodPost, "/admin/risk/emergency-switches", body, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("invalid switch %s = %d %v, want 400", body, code, out)
		}
	}
}
