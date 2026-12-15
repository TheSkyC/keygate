package handler

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestAdminRestoreDeviceSeatChecksIPConflict(t *testing.T) {
	f := newAPIFixture(t)
	lic := switchFixtureToDeviceSeats(t, f)
	const ip = "203.0.113.90"
	activate := func(identifier string) *model.DeviceSeat {
		t.Helper()
		out, err := f.s.ActivateDeviceSeatForKey(f.ctx, &model.Activation{
			LicenseID: lic.ID, Identifier: identifier, IdentifierType: "device",
			IPAddress: ip,
		}, 3, lic.LicenseKey, 0)
		if err != nil {
			t.Fatalf("activate %s: %v", identifier, err)
		}
		return out.Seat
	}
	first := activate("conflict-a")
	activate("conflict-b")
	if _, err := f.s.RevokeDeviceSeat(f.ctx, lic.ID, first.ID); err != nil {
		t.Fatalf("revoke first seat: %v", err)
	}
	enabled := true
	if _, err := f.s.UpdateLicenseIPPolicy(f.ctx, lic.ID, nil, &enabled); err != nil {
		t.Fatalf("enable seat IP limit: %v", err)
	}

	h := &AdminHandler{Store: f.s}
	restoreURL := "/admin/licenses/" + lic.ID + "/device-seats/" + first.ID + "/restore"
	code, out := f.call(h.RestoreDeviceSeat, http.MethodPost, restoreURL, "", nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: first.ID})
	if code != http.StatusConflict || errCode(out) != "DEVICE_SEAT_IP_LIMIT" {
		t.Fatalf("restore conflicting seat = %d %v, want 409 DEVICE_SEAT_IP_LIMIT", code, out)
	}

	enabled = false
	if _, err := f.s.UpdateLicenseIPPolicy(f.ctx, lic.ID, nil, &enabled); err != nil {
		t.Fatalf("disable seat IP limit: %v", err)
	}
	code, out = f.call(h.RestoreDeviceSeat, http.MethodPost, restoreURL, "", nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: first.ID})
	if code != http.StatusOK {
		t.Fatalf("restore after disabling limit = %d %v", code, out)
	}
}
