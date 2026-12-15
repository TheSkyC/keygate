package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestParseLicenseCleanupFilter(t *testing.T) {
	base := licenseCleanupRequest{
		ProductID:       "product-a",
		PlanID:          " plan-a ",
		BatchID:         " batch-a ",
		Notes:           " 渠道-淘宝 ",
		ActivationState: " activated ",
		Types:           []string{"revoked", "expired", "revoked"},
	}
	filter, problem := parseLicenseCleanupFilter(base, "product-a")
	if problem != "" {
		t.Fatalf("valid filter rejected: %s", problem)
	}
	if filter.ProductID != "product-a" || filter.PlanID != "plan-a" || filter.BatchID != "batch-a" || filter.Notes != "渠道-淘宝" {
		t.Fatalf("unexpected normalized filter: %+v", filter)
	}
	if filter.ActivationState != "activated" {
		t.Fatalf("activation state = %q, want activated", filter.ActivationState)
	}
	if len(filter.Types) != 2 || filter.Types[0] != model.LicenseCleanupTypeRevoked || filter.Types[1] != model.LicenseCleanupTypeExpired {
		t.Fatalf("types = %v, want deduplicated revoked+expired", filter.Types)
	}
	if filter.Limit != defaultLicenseCleanupPreviewLimit {
		t.Fatalf("default limit = %d, want %d", filter.Limit, defaultLicenseCleanupPreviewLimit)
	}

	from := "2026-12-01T00:00:00Z"
	to := "2026-12-31T23:59:59Z"
	withRange := base
	withRange.CreatedFrom = from
	withRange.CreatedTo = to
	withRange.InvalidatedFrom = from
	withRange.InvalidatedTo = to
	if _, problem = parseLicenseCleanupFilter(withRange, "product-a"); problem != "" {
		t.Fatalf("valid time range rejected: %s", problem)
	}

	minSeats := 0
	maxSeats := 0
	withRange.MinDeviceSeats = &minSeats
	withRange.MaxDeviceSeats = &maxSeats
	if _, problem = parseLicenseCleanupFilter(withRange, "product-a"); problem != "" {
		t.Fatalf("zero seat range rejected: %s", problem)
	}

	invalid := []struct {
		name string
		req  licenseCleanupRequest
	}{
		{name: "invalid created from", req: licenseCleanupRequest{ProductID: "product-a", CreatedFrom: "yesterday"}},
		{name: "created range reversed", req: licenseCleanupRequest{ProductID: "product-a", CreatedFrom: to, CreatedTo: from}},
		{name: "invalidated range reversed", req: licenseCleanupRequest{ProductID: "product-a", InvalidatedFrom: to, InvalidatedTo: from}},
		{name: "unknown activation state", req: licenseCleanupRequest{ProductID: "product-a", ActivationState: "used"}},
		{name: "negative min seats", req: licenseCleanupRequest{ProductID: "product-a", MinDeviceSeats: intPtr(-1)}},
		{name: "negative max seats", req: licenseCleanupRequest{ProductID: "product-a", MaxDeviceSeats: intPtr(-1)}},
		{name: "seats reversed", req: licenseCleanupRequest{ProductID: "product-a", MinDeviceSeats: intPtr(2), MaxDeviceSeats: intPtr(1)}},
		{name: "unknown type", req: licenseCleanupRequest{ProductID: "product-a", Types: []string{"deleted"}}},
		{name: "negative offset", req: licenseCleanupRequest{ProductID: "product-a", Offset: -1}},
		{name: "negative limit", req: licenseCleanupRequest{ProductID: "product-a", Limit: -1}},
		{name: "limit above cap", req: licenseCleanupRequest{ProductID: "product-a", Limit: maxLicenseCleanupPreviewLimit + 1}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, problem := parseLicenseCleanupFilter(tc.req, "product-a"); problem == "" {
				t.Fatal("invalid filter was accepted")
			}
		})
	}
}

func intPtr(v int) *int { return &v }

func newCleanupPlan(t *testing.T, f *apiFixture, graceDays int) *model.Plan {
	t.Helper()
	plan := &model.Plan{
		ProductID:      f.prodA.ID,
		Name:           "Cleanup " + f.suffix,
		Slug:           "cleanup-" + f.suffix,
		LicenseType:    "perpetual",
		LicenseModel:   "standard",
		MaxActivations: 100,
		GraceDays:      graceDays,
		Active:         true,
	}
	if err := f.s.CreatePlan(f.ctx, plan); err != nil {
		t.Fatalf("create cleanup plan: %v", err)
	}
	return plan
}

func newCleanupLicense(t *testing.T, f *apiFixture, planID, status, notes string, validUntil *time.Time) (*model.License, string) {
	t.Helper()
	key := license.GenerateKey("CLN")
	lic := &model.License{
		ProductID:  f.prodA.ID,
		PlanID:     planID,
		Email:      "cleanup-" + f.suffix + "@example.com",
		LicenseKey: key,
		Status:     status,
		Notes:      notes,
		ValidUntil: validUntil,
	}
	if err := f.s.CreateLicense(f.ctx, lic); err != nil {
		t.Fatalf("create cleanup license: %v", err)
	}
	return lic, key
}

func addCleanupDevice(t *testing.T, f *apiFixture, lic *model.License, seq int) (deviceID string) {
	t.Helper()
	now := time.Now().UTC()
	deviceID = fmt.Sprintf("cleanup-device-secret-%s-%d", f.suffix, seq)
	if err := f.s.CreateActivation(f.ctx, &model.Activation{
		LicenseID:      lic.ID,
		Identifier:     deviceID,
		IdentifierType: "device",
	}); err != nil {
		t.Fatalf("create cleanup activation: %v", err)
	}
	seat := &model.DeviceSeat{
		ID:                    store.NewID(),
		LicenseID:             lic.ID,
		SeatNo:                seq,
		DeviceIdentifier:      deviceID,
		IdentifierType:        "device",
		ActivationTermMinutes: 24 * 60,
		ActivatedAt:           now,
		ValidUntil:            now.Add(24 * time.Hour),
		ExpirySource:          model.DeviceSeatExpiryAutomatic,
	}
	if _, err := f.s.DB.NewInsert().Model(seat).Exec(f.ctx); err != nil {
		t.Fatalf("create cleanup device seat: %v", err)
	}
	return deviceID
}

func addCleanupSubscription(t *testing.T, f *apiFixture, lic *model.License, plan *model.Plan) {
	t.Helper()
	sub := &model.Subscription{
		ID:        store.NewID(),
		LicenseID: lic.ID,
		PlanID:    plan.ID,
		Status:    model.StatusRevoked,
	}
	if _, err := f.s.DB.NewInsert().Model(sub).Exec(f.ctx); err != nil {
		t.Fatalf("create cleanup subscription: %v", err)
	}
}

func cleanupData(out map[string]any) map[string]any {
	data, _ := out["data"].(map[string]any)
	return data
}

func cleanupItem(t *testing.T, data map[string]any, id string) map[string]any {
	t.Helper()
	items, _ := data["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if item["id"] == id {
			return item
		}
	}
	t.Fatalf("cleanup item %s not found in %v", id, items)
	return nil
}

func TestPreviewLicenseCleanup(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour)
	future := now.Add(48 * time.Hour)
	stale := now.Add(-8 * 24 * time.Hour)

	revokedClean, revokedKey := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "渠道-淘宝", nil)
	deviceID := addCleanupDevice(t, f, revokedClean, 1)
	_, expiredKey := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "渠道-拼多多", &past)
	revokedPaid, paidKey := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("payment_provider = ?", "stripe").
		Where("id = ?", revokedPaid.ID).
		Exec(f.ctx); err != nil {
		t.Fatalf("mark cleanup license paid: %v", err)
	}
	revokedSub, subKey := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	addCleanupSubscription(t, f, revokedSub, plan)
	newCleanupLicense(t, f, plan.ID, model.StatusCanceled, "", &future)
	newCleanupLicense(t, f, plan.ID, model.StatusCanceled, "", &past)
	newCleanupLicense(t, f, plan.ID, model.StatusActive, "", &stale)
	newCleanupLicense(t, f, plan.ID, model.StatusSuspended, "", &past)

	preview := func(body string, key *model.APIKey) (int, map[string]any) {
		return f.call(h.PreviewLicenseCleanup, http.MethodPost, "/admin/licenses/cleanup/preview", body, key)
	}
	defaultBody := fmt.Sprintf(`{"product_id":%q}`, f.prodA.ID)
	code, out := preview(defaultBody, nil)
	if code != http.StatusOK {
		t.Fatalf("default preview = %d %v", code, out)
	}
	data := cleanupData(out)
	if data["total"] != float64(4) || data["eligible"] != float64(2) || data["protected"] != float64(2) || data["released_device_seats"] != float64(1) {
		t.Fatalf("default preview counters = %v, want total=4 eligible=2 protected=2 seats=1", data)
	}
	byStatus, _ := data["by_status"].(map[string]any)
	if byStatus[model.StatusRevoked] != float64(3) || byStatus[model.StatusExpired] != float64(1) {
		t.Fatalf("by_status = %v", byStatus)
	}
	byReason, _ := data["by_reason"].(map[string]any)
	if byReason[string(model.LicenseCleanupReasonPaymentRecord)] != float64(1) ||
		byReason[string(model.LicenseCleanupReasonSubscriptionRecord)] != float64(1) {
		t.Fatalf("by_reason = %v", byReason)
	}
	token, _ := data["selection_token"].(string)
	if token == "" {
		t.Fatal("default preview returned no selection_token")
	}
	cleanItem := cleanupItem(t, data, revokedClean.ID)
	if cleanItem["deletable"] != true || cleanItem["license_key_masked"] == revokedKey || cleanItem["license_key_masked"] == "" {
		t.Fatalf("eligible item = %v", cleanItem)
	}
	paidItem := cleanupItem(t, data, revokedPaid.ID)
	if paidItem["deletable"] != false || paidItem["reason"] != string(model.LicenseCleanupReasonPaymentRecord) {
		t.Fatalf("paid item = %v", paidItem)
	}
	subItem := cleanupItem(t, data, revokedSub.ID)
	if subItem["deletable"] != false || subItem["reason"] != string(model.LicenseCleanupReasonSubscriptionRecord) {
		t.Fatalf("subscription item = %v", subItem)
	}

	encoded, _ := json.Marshal(out)
	for _, secret := range []string{revokedKey, expiredKey, paidKey, subKey, deviceID} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("preview response leaked %q: %s", secret, encoded)
		}
	}

	code, again := preview(defaultBody, nil)
	if code != http.StatusOK || cleanupData(again)["selection_token"] != token {
		t.Fatalf("repeat preview token changed: %d %v", code, again)
	}

	pageBody := fmt.Sprintf(`{"product_id":%q,"limit":1,"offset":1}`, f.prodA.ID)
	code, page := preview(pageBody, nil)
	if code != http.StatusOK {
		t.Fatalf("paged preview = %d %v", code, page)
	}
	pageData := cleanupData(page)
	if len(pageData["items"].([]any)) != 1 || pageData["selection_token"] != token || pageData["total"] != float64(4) {
		t.Fatalf("paged preview = %v, want one item and the full-filter token", pageData)
	}

	seatsBody := fmt.Sprintf(`{"product_id":%q,"min_device_seats":1}`, f.prodA.ID)
	code, seatsOut := preview(seatsBody, nil)
	if code != http.StatusOK {
		t.Fatalf("seat-filtered preview = %d %v", code, seatsOut)
	}
	seatsData := cleanupData(seatsOut)
	if seatsData["total"] != float64(1) || seatsData["eligible"] != float64(1) || seatsData["released_device_seats"] != float64(1) {
		t.Fatalf("seat-filtered preview = %v", seatsData)
	}

	notesBody := fmt.Sprintf(`{"product_id":%q,"notes":"淘宝"}`, f.prodA.ID)
	code, notesOut := preview(notesBody, nil)
	if code != http.StatusOK {
		t.Fatalf("notes-filtered preview = %d %v", code, notesOut)
	}
	if cleanupData(notesOut)["total"] != float64(1) {
		t.Fatalf("notes-filtered preview = %v", cleanupData(notesOut))
	}

	staleBody := fmt.Sprintf(`{"product_id":%q,"types":["stale_expired"]}`, f.prodA.ID)
	code, staleOut := preview(staleBody, nil)
	if code != http.StatusOK {
		t.Fatalf("stale preview = %d %v", code, staleOut)
	}
	staleData := cleanupData(staleOut)
	if staleData["total"] != float64(1) || staleData["eligible"] != float64(1) {
		t.Fatalf("stale preview = %v", staleData)
	}
	staleItems, _ := staleData["items"].([]any)
	if len(staleItems) != 1 || staleItems[0].(map[string]any)["cleanup_type"] != string(model.LicenseCleanupTypeStaleExpired) {
		t.Fatalf("stale items = %v", staleItems)
	}

	canceledBody := fmt.Sprintf(`{"product_id":%q,"types":["canceled"]}`, f.prodA.ID)
	code, canceledOut := preview(canceledBody, nil)
	if code != http.StatusOK {
		t.Fatalf("canceled preview = %d %v", code, canceledOut)
	}
	if cleanupData(canceledOut)["total"] != float64(1) {
		t.Fatalf("canceled preview = %v, want the expired canceled license only", cleanupData(canceledOut))
	}

	// A preview is read-only.
	var licenseCount, activationCount, seatCount int
	if err := f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE product_id = ?", f.prodA.ID).Scan(f.ctx, &licenseCount); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DB.NewRaw("SELECT COUNT(*) FROM activations WHERE license_id = ?", revokedClean.ID).Scan(f.ctx, &activationCount); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id = ?", revokedClean.ID).Scan(f.ctx, &seatCount); err != nil {
		t.Fatal(err)
	}
	_, _ = preview(defaultBody, nil)
	var afterLicenses, afterActivations, afterSeats int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE product_id = ?", f.prodA.ID).Scan(f.ctx, &afterLicenses)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM activations WHERE license_id = ?", revokedClean.ID).Scan(f.ctx, &afterActivations)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id = ?", revokedClean.ID).Scan(f.ctx, &afterSeats)
	if licenseCount != afterLicenses || activationCount != afterActivations || seatCount != afterSeats {
		t.Fatalf("preview mutated rows: licenses %d->%d activations %d->%d seats %d->%d",
			licenseCount, afterLicenses, activationCount, afterActivations, seatCount, afterSeats)
	}

	// A new eligible row changes the preview scope token.
	newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	code, changed := preview(defaultBody, nil)
	if code != http.StatusOK || cleanupData(changed)["selection_token"] == token {
		t.Fatalf("selection token did not change after adding an eligible license: %d %v", code, changed)
	}
}

func TestPreviewLicenseCleanupScopeAndValidation(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}
	preview := func(body string, key *model.APIKey) (int, map[string]any) {
		return f.call(h.PreviewLicenseCleanup, http.MethodPost, "/admin/licenses/cleanup/preview", body, key)
	}

	if code, out := preview(`{}`, nil); code != http.StatusBadRequest || errCode(out) != "BAD_REQUEST" {
		t.Fatalf("preview without product = %d %v, want 400 BAD_REQUEST", code, out)
	}
	otherProduct := fmt.Sprintf(`{"product_id":%q}`, f.prodB.ID)
	if code, out := preview(otherProduct, bound); code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound preview of another product = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}
	if code, out := preview(`{}`, bound); code != http.StatusOK {
		t.Fatalf("bound preview without product = %d %v, want 200 for its own product", code, out)
	}
	if code, out := preview(`{"product_id":"`+f.prodA.ID+`","types":["bogus"]}`, nil); code != http.StatusBadRequest {
		t.Fatalf("preview with unknown type = %d %v, want 400", code, out)
	}
}

func TestDeleteLicense(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour)

	lic, key := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "删除测试", &past)
	deviceID := addCleanupDevice(t, f, lic, 1)

	code, out := f.call(h.DeleteLicense, http.MethodDelete, "/admin/licenses/"+lic.ID,
		`{"reason":"测试清理","confirm_key":"ignored"}`, nil, gin.Param{Key: "id", Value: lic.ID})
	if code != http.StatusOK {
		t.Fatalf("delete expired license = %d %v", code, out)
	}
	data := cleanupData(out)
	if data["license_id"] != lic.ID || data["released_device_seats"] != float64(1) || data["activation_count"] != float64(1) {
		t.Fatalf("delete response = %v", data)
	}
	masked, _ := data["license_key_masked"].(string)
	if masked == "" || masked == key {
		t.Fatalf("delete response masked key = %q for %q", masked, key)
	}
	encoded, _ := json.Marshal(out)
	for _, secret := range []string{key, deviceID} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("delete response leaked %q: %s", secret, encoded)
		}
	}

	var licenseRows, activationRows, seatRows int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id = ?", lic.ID).Scan(f.ctx, &licenseRows)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM activations WHERE license_id = ?", lic.ID).Scan(f.ctx, &activationRows)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id = ?", lic.ID).Scan(f.ctx, &seatRows)
	if licenseRows != 0 || activationRows != 0 || seatRows != 0 {
		t.Fatalf("delete left rows: licenses=%d activations=%d seats=%d", licenseRows, activationRows, seatRows)
	}

	audit := new(model.AuditLog)
	if err := f.s.DB.NewSelect().Model(audit).
		Where("entity = ? AND entity_id = ? AND action = ?", model.AuditEntityLicense, lic.ID, model.AuditActionLicenseDeleted).
		Scan(f.ctx); err != nil {
		t.Fatalf("read deletion audit: %v", err)
	}
	if audit.ProductID != f.prodA.ID || audit.ActorType != "admin" {
		t.Fatalf("deletion audit metadata = %+v", audit)
	}
	if audit.Changes["license_key_masked"] != masked || audit.Changes["reason"] != "测试清理" {
		t.Fatalf("deletion audit changes = %v", audit.Changes)
	}
	if _, exists := audit.Changes["license_key"]; exists {
		t.Fatalf("deletion audit contains plaintext license_key field: %v", audit.Changes)
	}
	auditJSON, _ := json.Marshal(audit.Changes)
	for _, secret := range []string{key, deviceID} {
		if strings.Contains(string(auditJSON), secret) {
			t.Fatalf("deletion audit leaked %q: %s", secret, auditJSON)
		}
	}

	// The deleted key is free to be issued again as a new license.
	reissued := &model.License{
		ProductID:  f.prodA.ID,
		PlanID:     plan.ID,
		Email:      "reissued-" + f.suffix + "@example.com",
		LicenseKey: key,
		Status:     model.StatusActive,
	}
	if err := f.s.CreateLicense(f.ctx, reissued); err != nil {
		t.Fatalf("reissue deleted key: %v", err)
	}
	if reissued.ID == lic.ID {
		t.Fatalf("reissued license reused id %s", reissued.ID)
	}
}

func TestDeleteLicenseRefusalsAndScope(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour)

	del := func(id string, key *model.APIKey, body string) (int, map[string]any) {
		return f.call(h.DeleteLicense, http.MethodDelete, "/admin/licenses/"+id, body, key, gin.Param{Key: "id", Value: id})
	}
	if code, out := del("no-such-license", nil, ""); code != http.StatusNotFound {
		t.Fatalf("delete missing license = %d %v, want 404", code, out)
	}
	if code, out := del(f.licA.ID, nil, ""); code != http.StatusConflict || errCode(out) != "LICENSE_STILL_ACTIVE" {
		t.Fatalf("delete active license = %d %v, want 409 LICENSE_STILL_ACTIVE", code, out)
	}
	suspended, _ := newCleanupLicense(t, f, plan.ID, model.StatusSuspended, "", &past)
	if code, out := del(suspended.ID, nil, ""); code != http.StatusForbidden || errCode(out) != "LICENSE_SUSPENDED" {
		t.Fatalf("delete suspended license = %d %v, want 403 LICENSE_SUSPENDED", code, out)
	}
	paid, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).Set("payment_provider = ?", "stripe").Where("id = ?", paid.ID).Exec(f.ctx); err != nil {
		t.Fatal(err)
	}
	if code, out := del(paid.ID, nil, ""); code != http.StatusConflict || errCode(out) != "LICENSE_HAS_PAYMENT_RECORD" {
		t.Fatalf("delete paid license = %d %v, want 409 LICENSE_HAS_PAYMENT_RECORD", code, out)
	}
	sub, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	addCleanupSubscription(t, f, sub, plan)
	if code, out := del(sub.ID, nil, ""); code != http.StatusConflict || errCode(out) != "LICENSE_HAS_SUBSCRIPTION_RECORD" {
		t.Fatalf("delete subscribed license = %d %v, want 409 LICENSE_HAS_SUBSCRIPTION_RECORD", code, out)
	}

	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).Set("status = ?", model.StatusRevoked).Where("id = ?", f.licB.ID).Exec(f.ctx); err != nil {
		t.Fatal(err)
	}
	if code, out := del(f.licB.ID, bound, ""); code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound delete of another product = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}
	var stillThere int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id = ?", f.licB.ID).Scan(f.ctx, &stillThere)
	if stillThere != 1 {
		t.Fatalf("scoped-out license was deleted (count=%d)", stillThere)
	}

	longReason := strings.Repeat("a", maxLicenseCleanupReasonRunes+1)
	if !utf8.ValidString(longReason) {
		t.Fatal("test reason is not valid UTF-8")
	}
	if code, out := del(suspended.ID, nil, fmt.Sprintf(`{"reason":%q}`, longReason)); code != http.StatusBadRequest {
		t.Fatalf("delete with overlong reason = %d %v, want 400", code, out)
	}
	if code, out := del(suspended.ID, nil, `{`); code != http.StatusBadRequest {
		t.Fatalf("delete with malformed JSON = %d %v, want 400", code, out)
	}
}

func TestDeleteLicenseAuditFailureRollsBack(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	past := time.Now().UTC().Add(-48 * time.Hour)
	lic, _ := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "", &past)
	_ = addCleanupDevice(t, f, lic, 1)

	fn := "fail_cleanup_audit_" + strings.ReplaceAll(lic.ID, "-", "")
	if _, err := f.s.DB.ExecContext(f.ctx, fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'database unavailable'; END $$`, fn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.s.DB.ExecContext(f.ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON audit_logs", fn))
		_, _ = f.s.DB.ExecContext(f.ctx, fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", fn))
	})
	if _, err := f.s.DB.ExecContext(f.ctx, fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON audit_logs FOR EACH ROW
		WHEN (NEW.entity = 'license' AND NEW.entity_id = '%s' AND NEW.action = 'deleted')
		EXECUTE FUNCTION %s()`, fn, lic.ID, fn)); err != nil {
		t.Fatal(err)
	}

	code, out := f.call(h.DeleteLicense, http.MethodDelete, "/admin/licenses/"+lic.ID, "", nil,
		gin.Param{Key: "id", Value: lic.ID})
	errObj, _ := out["error"].(map[string]any)
	if code != http.StatusInternalServerError || errCode(out) != "INTERNAL_ERROR" || strings.Contains(fmt.Sprint(errObj["message"]), "database unavailable") {
		t.Fatalf("delete with failing audit = %d %v, want 500 without trigger detail", code, out)
	}
	var licenses, activations, seats int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id = ?", lic.ID).Scan(f.ctx, &licenses)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM activations WHERE license_id = ?", lic.ID).Scan(f.ctx, &activations)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id = ?", lic.ID).Scan(f.ctx, &seats)
	if licenses != 1 || activations != 1 || seats != 1 {
		t.Fatalf("failed audit left partial deletion: licenses=%d activations=%d seats=%d", licenses, activations, seats)
	}
}
