package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

func switchFixtureToDeviceSeats(t *testing.T, f *apiFixture) *model.License {
	t.Helper()
	if _, err := f.s.DB.NewRaw(`
		UPDATE plans
		   SET activation_term_scope = 'device',
		       activation_term_minutes = 1440,
		       activation_term_days = 1,
		       max_activations = 3,
		       grace_days = 0
		 WHERE id = ?`, f.planA.ID).Exec(f.ctx); err != nil {
		t.Fatalf("configure device-seat plan: %v", err)
	}
	if _, err := f.s.DB.NewRaw(`
		UPDATE licenses
		   SET activation_term_scope = 'device',
		       activation_term_minutes = 1440
		 WHERE id = ?`, f.licA.ID).Exec(f.ctx); err != nil {
		t.Fatalf("configure device-seat license: %v", err)
	}
	lic, err := f.s.FindLicenseByID(f.ctx, f.licA.ID)
	if err != nil {
		t.Fatalf("reload device-seat license: %v", err)
	}
	return lic
}

func activateHandlerSeat(t *testing.T, f *apiFixture, lic *model.License, identifier, label string) {
	t.Helper()
	if _, err := f.s.ActivateDeviceSeatForKey(f.ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: identifier, IdentifierType: "device", Label: label,
	}, 3, lic.LicenseKey, 0); err != nil {
		t.Fatalf("activate %s: %v", identifier, err)
	}
}

func deviceSeatData(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	data, ok := out["data"].(map[string]any)
	if !ok {
		t.Fatalf("response data = %#v", out["data"])
	}
	return data
}

func pollDeviceSeatAudits(t *testing.T, f *apiFixture, seatIDs []string, want int) []string {
	t.Helper()
	var rows []string
	for range 60 {
		rows = nil
		_ = f.s.DB.NewRaw(`
			SELECT action || ' ' || changes::text
			  FROM audit_logs
			 WHERE entity = 'device_seat'
			   AND entity_id IN (?)
			 ORDER BY created_at, id`, bun.In(seatIDs)).Scan(f.ctx, &rows)
		if len(rows) >= want {
			return rows
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device seat audit rows = %v, want %d", rows, want)
	return nil
}

func TestAdminDeviceSeatsListAndActions(t *testing.T) {
	f := newAPIFixture(t)
	lic := switchFixtureToDeviceSeats(t, f)
	activateHandlerSeat(t, f, lic, "machine-alpha-fingerprint", "Alpha")
	activateHandlerSeat(t, f, lic, "machine-beta-fingerprint", "Beta")
	h := &AdminHandler{Store: f.s}

	listURL := "/admin/licenses/" + lic.ID + "/device-seats"
	code, out := f.call(h.ListDeviceSeats, http.MethodGet, listURL, "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("list device seats = %d %v", code, out)
	}
	data := deviceSeatData(t, out)
	summary, _ := data["summary"].(map[string]any)
	if summary["capacity"] != float64(3) || summary["consumed"] != float64(2) ||
		summary["available"] != float64(1) || summary["active"] != float64(2) ||
		summary["expired"] != float64(0) || summary["revoked"] != float64(0) {
		t.Fatalf("device seat summary = %v", summary)
	}
	rows, _ := data["device_seats"].([]any)
	if len(rows) != 2 {
		t.Fatalf("device seat rows = %v, want 2", rows)
	}
	var alphaID, betaID string
	for i, raw := range rows {
		row := raw.(map[string]any)
		if row["seat_no"] != float64(i+1) {
			t.Fatalf("row %d seat_no = %v, want %d", i, row["seat_no"], i+1)
		}
		if _, leaked := row["device_identifier"]; leaked {
			t.Fatalf("admin response leaked the full device identifier: %v", row)
		}
		ref, _ := row["device_ref"].(string)
		if len(ref) != 16 {
			t.Fatalf("device_ref = %q, want a 16-character non-reversible reference", ref)
		}
		if row["status"] != "active" || row["remaining_seconds"].(float64) <= 0 {
			t.Fatalf("active row = %v", row)
		}
		if i == 0 {
			alphaID = row["id"].(string)
		} else {
			betaID = row["id"].(string)
		}
	}

	setURL := listURL + "/" + alphaID
	setPast := fmt.Sprintf(`{"valid_until":%q,"note":"  渠道补发  "}`,
		time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	code, out = f.call(h.SetDeviceSeatValidUntil, http.MethodPatch, setURL, setPast, nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: alphaID})
	if code != http.StatusOK {
		t.Fatalf("set deadline = %d %v", code, out)
	}
	updated := deviceSeatData(t, out)
	if updated["status"] != "expired" || updated["expiry_source"] != "manual" ||
		updated["expiry_note"] != "渠道补发" || updated["remaining_seconds"] != float64(0) {
		t.Fatalf("deadline update response = %v", updated)
	}

	code, out = f.call(h.ListDeviceSeats, http.MethodGet, listURL+"?status=expired", "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("list expired device seats = %d %v", code, out)
	}
	data = deviceSeatData(t, out)
	if data["total"] != float64(1) {
		t.Fatalf("expired filter total = %v, want 1", data["total"])
	}

	extendURL := setURL + "/extend"
	code, out = f.call(h.ExtendDeviceSeat, http.MethodPost, extendURL,
		`{"minutes":60,"note":"人工补偿"}`, nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: alphaID})
	if code != http.StatusOK {
		t.Fatalf("extend seat = %d %v", code, out)
	}
	updated = deviceSeatData(t, out)
	deadline, _ := time.Parse(time.RFC3339, updated["valid_until"].(string))
	if updated["status"] != "active" || !deadline.After(time.Now().Add(55*time.Minute)) ||
		updated["expiry_note"] != "人工补偿" {
		t.Fatalf("extended seat = %v", updated)
	}

	revokeURL := listURL + "/" + betaID + "/revoke"
	code, out = f.call(h.RevokeDeviceSeat, http.MethodPost, revokeURL,
		`{"note":"abuse"}`, nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: betaID})
	if code != http.StatusOK {
		t.Fatalf("revoke seat = %d %v", code, out)
	}
	updated = deviceSeatData(t, out)
	if updated["status"] != "revoked" || updated["remaining_seconds"] != float64(0) {
		t.Fatalf("revoked seat = %v", updated)
	}

	code, out = f.call(h.ListDeviceSeats, http.MethodGet, listURL, "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("list after revoke = %d %v", code, out)
	}
	summary = deviceSeatData(t, out)["summary"].(map[string]any)
	if summary["consumed"] != float64(2) || summary["available"] != float64(1) ||
		summary["active"] != float64(1) || summary["revoked"] != float64(1) {
		t.Fatalf("summary after revoke = %v", summary)
	}

	restoreURL := listURL + "/" + betaID + "/restore"
	code, out = f.call(h.RestoreDeviceSeat, http.MethodPost, restoreURL, "", nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: betaID})
	if code != http.StatusOK {
		t.Fatalf("restore seat = %d %v", code, out)
	}
	updated = deviceSeatData(t, out)
	if updated["status"] != "active" || updated["revoked_at"] != nil {
		t.Fatalf("restored seat = %v", updated)
	}

	// The row belongs to licence A, so licence B must not be able to address it.
	code, out = f.call(h.RevokeDeviceSeat, http.MethodPost,
		"/admin/licenses/"+f.licB.ID+"/device-seats/"+alphaID+"/revoke", "", nil,
		gin.Param{Key: "id", Value: f.licB.ID}, gin.Param{Key: "seat_id", Value: alphaID})
	if code != http.StatusNotFound || errCode(out) != "DEVICE_SEAT_NOT_FOUND" {
		t.Fatalf("cross-license revoke = %d %v", code, out)
	}

	otherProductKey := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeLicensesWrite}}
	code, out = f.call(h.ListDeviceSeats, http.MethodGet, listURL, "", otherProductKey,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("list with another product's API key = %d %v", code, out)
	}

	if code, out = f.call(h.SetDeviceSeatValidUntil, http.MethodPatch, setURL,
		`{"valid_until":"tomorrow"}`, nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: alphaID}); code != http.StatusBadRequest {
		t.Fatalf("invalid deadline = %d %v", code, out)
	}
	if code, out = f.call(h.ExtendDeviceSeat, http.MethodPost, extendURL,
		`{"minutes":0}`, nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: alphaID}); code != http.StatusBadRequest {
		t.Fatalf("zero extension = %d %v", code, out)
	}
	if code, out = f.call(h.ExtendDeviceSeat, http.MethodPost, extendURL,
		fmt.Sprintf(`{"minutes":1,"note":%q}`, strings.Repeat("x", 501)), nil,
		gin.Param{Key: "id", Value: lic.ID}, gin.Param{Key: "seat_id", Value: alphaID}); code != http.StatusBadRequest {
		t.Fatalf("oversized note = %d %v", code, out)
	}

	audits := pollDeviceSeatAudits(t, f, []string{alphaID, betaID}, 4)
	joined := strings.Join(audits, "\n")
	for _, want := range []string{"expiry_changed", "extended", "revoked", "restored"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("audit rows %v do not contain %q", audits, want)
		}
	}
	for _, secret := range []string{"machine-alpha-fingerprint", "machine-beta-fingerprint", lic.LicenseKey} {
		if strings.Contains(joined, secret) {
			t.Fatalf("audit rows leaked %q: %s", secret, joined)
		}
	}
}

func TestAdminDeviceSeatsListEmptyAndMissingLicense(t *testing.T) {
	f := newAPIFixture(t)
	lic := switchFixtureToDeviceSeats(t, f)
	h := &AdminHandler{Store: f.s}

	code, out := f.call(h.ListDeviceSeats, http.MethodGet,
		"/admin/licenses/"+lic.ID+"/device-seats", "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("empty list = %d %v", code, out)
	}
	data := deviceSeatData(t, out)
	rows, ok := data["device_seats"].([]any)
	if !ok || len(rows) != 0 {
		t.Fatalf("empty list rows = %#v, want []", data["device_seats"])
	}
	summary := data["summary"].(map[string]any)
	if summary["capacity"] != float64(3) || summary["consumed"] != float64(0) ||
		summary["available"] != float64(3) {
		t.Fatalf("empty summary = %v", summary)
	}

	code, out = f.call(h.ListDeviceSeats, http.MethodGet,
		"/admin/licenses/"+"missing-"+f.suffix+"/device-seats", "", nil,
		gin.Param{Key: "id", Value: "missing-" + f.suffix})
	if code != http.StatusNotFound {
		t.Fatalf("missing license list = %d %v", code, out)
	}
}

func TestAdminDeviceSeatRevokeIsIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	lic := switchFixtureToDeviceSeats(t, f)
	activateHandlerSeat(t, f, lic, "machine-idempotent-fingerprint", "Idempotent")
	h := &AdminHandler{Store: f.s}

	code, out := f.call(h.ListDeviceSeats, http.MethodGet,
		"/admin/licenses/"+lic.ID+"/device-seats", "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("list = %d %v", code, out)
	}
	rows := deviceSeatData(t, out)["device_seats"].([]any)
	seatID := rows[0].(map[string]any)["id"].(string)
	path := "/admin/licenses/" + lic.ID + "/device-seats/" + seatID + "/revoke"
	params := []gin.Param{{Key: "id", Value: lic.ID}, {Key: "seat_id", Value: seatID}}

	code, out = f.call(h.RevokeDeviceSeat, http.MethodPost, path, "", nil, params...)
	if code != http.StatusOK {
		t.Fatalf("first revoke = %d %v", code, out)
	}
	firstRevokedAt := deviceSeatData(t, out)["revoked_at"]
	code, out = f.call(h.RevokeDeviceSeat, http.MethodPost, path, "", nil, params...)
	if code != http.StatusOK {
		t.Fatalf("second revoke = %d %v", code, out)
	}
	if second := deviceSeatData(t, out)["revoked_at"]; second != firstRevokedAt {
		t.Fatalf("repeat revoke changed revoked_at from %v to %v", firstRevokedAt, second)
	}

	// The response must still be ordinary JSON and never include a full fingerprint.
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "machine-idempotent-fingerprint") {
		t.Fatalf("response leaked the device fingerprint: %s", raw)
	}
}
