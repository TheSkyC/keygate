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

func TestLicenseCleanupBulkRequestBinding(t *testing.T) {
	var req licenseCleanupBulkRequest
	body := `{"product_id":"product-a","plan_id":"plan-a","batch_id":"batch-a","notes":"渠道-淘宝","types":["revoked"],"selection_mode":"selected","license_ids":["license-a"],"selection_token":"v1:token","confirm_count":1,"reason":"清理测试"}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal bulk cleanup request: %v", err)
	}
	if req.ProductID != "product-a" || req.PlanID != "plan-a" || req.BatchID != "batch-a" || req.Notes != "渠道-淘宝" {
		t.Fatalf("embedded filter fields were not decoded: %+v", req)
	}
	if len(req.Types) != 1 || req.Types[0] != "revoked" {
		t.Fatalf("types = %v, want [revoked]", req.Types)
	}
	if req.SelectionMode != "selected" || len(req.LicenseIDs) != 1 || req.LicenseIDs[0] != "license-a" ||
		req.SelectionToken != "v1:token" || req.ConfirmCount != 1 || req.Reason != "清理测试" {
		t.Fatalf("bulk cleanup request = %+v", req)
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

func makeCleanupLicenseDeviceScoped(t *testing.T, f *apiFixture, lic *model.License) {
	t.Helper()
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("activation_term_scope = ?", model.ActivationTermScopeDevice).
		Set("activation_term_minutes = ?", 24*60).
		Where("id = ?", lic.ID).
		Exec(f.ctx); err != nil {
		t.Fatalf("make cleanup license device-scoped: %v", err)
	}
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

func cleanupSelectionToken(t *testing.T, f *apiFixture, h *AdminHandler, body string) string {
	t.Helper()
	code, out := f.call(h.PreviewLicenseCleanup, http.MethodPost, "/admin/licenses/cleanup/preview", body, nil)
	if code != http.StatusOK {
		t.Fatalf("cleanup preview = %d %v", code, out)
	}
	token, _ := cleanupData(out)["selection_token"].(string)
	if token == "" {
		t.Fatalf("cleanup preview returned no selection token: %v", out)
	}
	return token
}

func TestLicenseListAndDetailExposeCleanupEligibility(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)

	clean, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	makeCleanupLicenseDeviceScoped(t, f, clean)
	addCleanupDevice(t, f, clean, 1)
	paid, _ := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "", nil)
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("payment_provider = ?", "stripe").
		Where("id = ?", paid.ID).
		Exec(f.ctx); err != nil {
		t.Fatalf("mark cleanup license paid: %v", err)
	}
	subscribed, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	addCleanupSubscription(t, f, subscribed, plan)

	code, out := f.call(h.ListLicenses, http.MethodGet,
		"/admin/licenses?product_id="+f.prodA.ID+"&limit=200", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list licenses = %d %v", code, out)
	}
	data := cleanupData(out)
	assessments, ok := data["license_cleanup"].(map[string]any)
	if !ok {
		t.Fatalf("list response has no license_cleanup map: %v", data)
	}
	assertAssessment := func(name string, raw any, deletable bool, reason model.LicenseCleanupReason) {
		t.Helper()
		got, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("%s assessment = %T %v", name, raw, raw)
		}
		if got["deletable"] != deletable {
			t.Fatalf("%s deletable = %v, want %v (%v)", name, got["deletable"], deletable, got)
		}
		if reason == "" {
			if _, present := got["reason"]; present {
				t.Fatalf("%s unexpected reason in %v", name, got)
			}
		} else if got["reason"] != string(reason) {
			t.Fatalf("%s reason = %v, want %q", name, got["reason"], reason)
		}
	}
	assertAssessment("clean list item", assessments[clean.ID], true, "")
	assertAssessment("paid list item", assessments[paid.ID], false, model.LicenseCleanupReasonPaymentRecord)
	assertAssessment("subscribed list item", assessments[subscribed.ID], false, model.LicenseCleanupReasonSubscriptionRecord)
	listItems, _ := data["licenses"].([]any)
	var cleanRow map[string]any
	for _, raw := range listItems {
		row, _ := raw.(map[string]any)
		if row["id"] == clean.ID {
			cleanRow = row
			break
		}
	}
	if cleanRow == nil || cleanRow["activation_count"] != float64(1) || cleanRow["device_seat_count"] != float64(1) {
		t.Fatalf("clean list row counts = %v, want activation_count=1 and device_seat_count=1", cleanRow)
	}

	for _, tc := range []struct {
		name      string
		license   *model.License
		deletable bool
		reason    model.LicenseCleanupReason
	}{
		{name: "clean", license: clean, deletable: true},
		{name: "paid", license: paid, reason: model.LicenseCleanupReasonPaymentRecord},
		{name: "subscribed", license: subscribed, reason: model.LicenseCleanupReasonSubscriptionRecord},
	} {
		code, detail := f.call(h.GetLicense, http.MethodGet, "/admin/licenses/"+tc.license.ID, "", nil,
			gin.Param{Key: "id", Value: tc.license.ID})
		if code != http.StatusOK {
			t.Fatalf("detail of %s license = %d %v", tc.name, code, detail)
		}
		detailData := cleanupData(detail)
		if tc.name == "clean" && (detailData["activation_count"] != float64(1) || detailData["device_seat_count"] != float64(1)) {
			t.Fatalf("clean detail counts = %v, want activation_count=1 and device_seat_count=1", detailData)
		}
		if _, leaked := detailData["HasSubscription"]; leaked {
			t.Fatalf("detail of %s license leaked HasSubscription: %v", tc.name, detailData)
		}
		assertAssessment(tc.name+" detail item", detailData["cleanup"], tc.deletable, tc.reason)
	}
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
	makeCleanupLicenseDeviceScoped(t, f, lic)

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
		ProductID:             f.prodA.ID,
		PlanID:                plan.ID,
		Email:                 "reissued-" + f.suffix + "@example.com",
		LicenseKey:            key,
		Status:                model.StatusActive,
		ActivationTermMinutes: 24 * 60,
		ActivationTermScope:   model.ActivationTermScopeDevice,
	}
	if err := f.s.CreateLicense(f.ctx, reissued); err != nil {
		t.Fatalf("reissue deleted key: %v", err)
	}
	if reissued.ID == lic.ID {
		t.Fatalf("reissued license reused id %s", reissued.ID)
	}
	reissuedSeats, err := f.s.CountDeviceSeats(f.ctx, reissued.ID)
	if err != nil {
		t.Fatalf("count reissued device seats: %v", err)
	}
	reissuedActivations, err := f.s.CountActivations(f.ctx, reissued.ID)
	if err != nil {
		t.Fatalf("count reissued activations: %v", err)
	}
	if reissuedSeats != 0 || reissuedActivations != 0 {
		t.Fatalf("reissued license inherited usage: seats=%d activations=%d", reissuedSeats, reissuedActivations)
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

func TestCleanupLicensesSelectedBulk(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour)

	revokedA, keyA := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "渠道-A", nil)
	deviceA1 := addCleanupDevice(t, f, revokedA, 1)
	deviceA2 := addCleanupDevice(t, f, revokedA, 2)
	expiredB, keyB := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "渠道-B", &past)
	deviceB := addCleanupDevice(t, f, expiredB, 1)
	paid, paidKey := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("payment_provider = ?", "stripe").
		Where("id = ?", paid.ID).
		Exec(f.ctx); err != nil {
		t.Fatal(err)
	}
	active, activeKey := newCleanupLicense(t, f, plan.ID, model.StatusActive, "", nil)
	unselected, unselectedKey := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "渠道-C", nil)

	previewBody := fmt.Sprintf(`{"product_id":%q}`, f.prodA.ID)
	token := cleanupSelectionToken(t, f, h, previewBody)
	missingID := "missing-" + f.suffix
	bodyBytes, err := json.Marshal(map[string]any{
		"product_id":      f.prodA.ID,
		"selection_mode":  "selected",
		"license_ids":     []string{revokedA.ID, expiredB.ID, paid.ID, missingID},
		"selection_token": token,
		"confirm_count":   4,
		"reason":          "渠道清理",
	})
	if err != nil {
		t.Fatal(err)
	}
	code, out := f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(bodyBytes), nil)
	if code != http.StatusOK {
		t.Fatalf("bulk cleanup selected = %d %v", code, out)
	}
	data := cleanupData(out)
	if data["requested_count"] != float64(4) || data["deleted_count"] != float64(2) ||
		data["skipped_count"] != float64(2) || data["released_device_seats"] != float64(3) {
		t.Fatalf("bulk cleanup counters = %v", data)
	}
	batchOperationID, _ := data["batch_operation_id"].(string)
	if batchOperationID == "" {
		t.Fatalf("bulk cleanup response has no batch_operation_id: %v", data)
	}
	deletedIDs, _ := data["deleted_license_ids"].([]any)
	if len(deletedIDs) != 2 {
		t.Fatalf("deleted_license_ids = %v", deletedIDs)
	}
	skippedItems, _ := data["skipped_items"].([]any)
	skipReasons := make(map[string]string, len(skippedItems))
	for _, raw := range skippedItems {
		item, _ := raw.(map[string]any)
		id, _ := item["license_id"].(string)
		reason, _ := item["reason"].(string)
		skipReasons[id] = reason
	}
	if skipReasons[paid.ID] != string(model.LicenseCleanupReasonPaymentRecord) ||
		skipReasons[missingID] != store.LicenseCleanupSkipNotFound {
		t.Fatalf("skipped_items = %v", skippedItems)
	}

	var deletedRows, activationRows, seatRows, keptRows int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id IN (?, ?)", revokedA.ID, expiredB.ID).Scan(f.ctx, &deletedRows)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM activations WHERE license_id IN (?, ?)", revokedA.ID, expiredB.ID).Scan(f.ctx, &activationRows)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id IN (?, ?)", revokedA.ID, expiredB.ID).Scan(f.ctx, &seatRows)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id IN (?, ?, ?)", paid.ID, active.ID, unselected.ID).Scan(f.ctx, &keptRows)
	if deletedRows != 0 || activationRows != 0 || seatRows != 0 || keptRows != 3 {
		t.Fatalf("bulk cleanup row state: deleted=%d activations=%d seats=%d kept=%d", deletedRows, activationRows, seatRows, keptRows)
	}

	var perLicenseAudits int
	if err := f.s.DB.NewSelect().Table("audit_logs").
		Where("entity = ? AND action = ? AND changes->>'batch_operation_id' = ?",
			model.AuditEntityLicense, model.AuditActionLicenseDeleted, batchOperationID).
		ColumnExpr("COUNT(*)").
		Scan(f.ctx, &perLicenseAudits); err != nil {
		t.Fatal(err)
	}
	if perLicenseAudits != 2 {
		t.Fatalf("per-license deletion audits = %d, want 2", perLicenseAudits)
	}
	summary := new(model.AuditLog)
	if err := f.s.DB.NewSelect().Model(summary).
		Where("entity = ? AND entity_id = ? AND action = ?",
			model.AuditEntityLicenseCleanup, batchOperationID, model.AuditActionLicenseCleanupCompleted).
		Scan(f.ctx); err != nil {
		t.Fatalf("read bulk cleanup audit: %v", err)
	}
	if summary.ProductID != f.prodA.ID || summary.Changes["deleted_count"] != float64(2) ||
		summary.Changes["skipped_count"] != float64(2) || summary.Changes["released_device_seats"] != float64(3) ||
		summary.Changes["reason"] != "渠道清理" {
		t.Fatalf("bulk cleanup audit changes = %v", summary.Changes)
	}

	var auditText string
	if err := f.s.DB.NewRaw(
		"SELECT COALESCE(string_agg(changes::text, ' '), '') FROM audit_logs WHERE (entity = ? AND entity_id = ?) OR changes->>'batch_operation_id' = ?",
		model.AuditEntityLicenseCleanup, batchOperationID, batchOperationID,
	).Scan(f.ctx, &auditText); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(out)
	for _, secret := range []string{keyA, keyB, paidKey, activeKey, unselectedKey, deviceA1, deviceA2, deviceB} {
		if strings.Contains(string(encoded), secret) || strings.Contains(auditText, secret) {
			t.Fatalf("bulk cleanup response or audit leaked %q", secret)
		}
	}
	if strings.Contains(auditText, active.ID) || strings.Contains(auditText, unselected.ID) {
		t.Fatalf("bulk cleanup audit mentions an unselected license: %s", auditText)
	}

	reissued := &model.License{
		ProductID:  f.prodA.ID,
		PlanID:     plan.ID,
		Email:      "bulk-reissued-" + f.suffix + "@example.com",
		LicenseKey: keyA,
		Status:     model.StatusActive,
	}
	if err := f.s.CreateLicense(f.ctx, reissued); err != nil {
		t.Fatalf("reissue bulk-deleted key: %v", err)
	}
	if reissued.ID == revokedA.ID {
		t.Fatalf("reissued license reused id %s", reissued.ID)
	}
}

func TestCleanupLicensesAllRequiresFreshPreview(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	past := time.Now().UTC().Add(-48 * time.Hour)

	first, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	second, _ := newCleanupLicense(t, f, plan.ID, model.StatusExpired, "", &past)
	previewBody := fmt.Sprintf(`{"product_id":%q}`, f.prodA.ID)
	staleToken := cleanupSelectionToken(t, f, h, previewBody)

	third, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	request := func(token string, confirm int) (int, map[string]any) {
		body, _ := json.Marshal(map[string]any{
			"product_id":      f.prodA.ID,
			"selection_mode":  "all",
			"selection_token": token,
			"confirm_count":   confirm,
		})
		return f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(body), nil)
	}

	code, out := request(staleToken, 2)
	if code != http.StatusConflict || errCode(out) != "LICENSE_CLEANUP_SCOPE_CHANGED" {
		t.Fatalf("stale all-selection cleanup = %d %v, want 409 LICENSE_CLEANUP_SCOPE_CHANGED", code, out)
	}
	var remaining int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id IN (?, ?, ?)", first.ID, second.ID, third.ID).Scan(f.ctx, &remaining)
	if remaining != 3 {
		t.Fatalf("stale cleanup deleted rows: remaining=%d", remaining)
	}

	freshToken := cleanupSelectionToken(t, f, h, previewBody)
	code, out = request(freshToken, 2)
	if code != http.StatusBadRequest || errCode(out) != "LICENSE_CLEANUP_SELECTION_INVALID" {
		t.Fatalf("wrong confirmation count = %d %v, want 400 LICENSE_CLEANUP_SELECTION_INVALID", code, out)
	}

	code, out = request(freshToken, 3)
	if code != http.StatusOK {
		t.Fatalf("all-selection cleanup = %d %v", code, out)
	}
	if cleanupData(out)["deleted_count"] != float64(3) || cleanupData(out)["skipped_count"] != float64(0) {
		t.Fatalf("all-selection cleanup response = %v", cleanupData(out))
	}
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id IN (?, ?, ?)", first.ID, second.ID, third.ID).Scan(f.ctx, &remaining)
	if remaining != 0 {
		t.Fatalf("all-selection cleanup left %d licenses", remaining)
	}
}

func TestCleanupLicensesScopeAndLimit(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	eligible, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	previewBody := fmt.Sprintf(`{"product_id":%q}`, f.prodA.ID)
	token := cleanupSelectionToken(t, f, h, previewBody)
	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}

	otherProductBody, _ := json.Marshal(map[string]any{
		"product_id":      f.prodB.ID,
		"selection_mode":  "all",
		"selection_token": token,
		"confirm_count":   1,
	})
	code, out := f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(otherProductBody), bound)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("bound cleanup of another product = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}

	selectedBody, _ := json.Marshal(map[string]any{
		"product_id":      f.prodA.ID,
		"selection_mode":  "selected",
		"license_ids":     []string{eligible.ID, f.licB.ID},
		"selection_token": token,
		"confirm_count":   2,
	})
	code, out = f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(selectedBody), nil)
	if code != http.StatusOK {
		t.Fatalf("cleanup with out-of-scope selection = %d %v", code, out)
	}
	data := cleanupData(out)
	if data["deleted_count"] != float64(1) || data["skipped_count"] != float64(1) {
		t.Fatalf("out-of-scope cleanup counters = %v", data)
	}
	skipped, _ := data["skipped_items"].([]any)
	if len(skipped) != 1 || skipped[0].(map[string]any)["reason"] != store.LicenseCleanupSkipOutOfScope {
		t.Fatalf("out-of-scope skipped items = %v", skipped)
	}
	var otherStillThere int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id = ?", f.licB.ID).Scan(f.ctx, &otherStillThere)
	if otherStillThere != 1 {
		t.Fatalf("out-of-scope license was deleted (count=%d)", otherStillThere)
	}

	tooMany := make([]string, model.MaxLicenseCleanupBatch+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("limit-%03d", i)
	}
	limitBody, _ := json.Marshal(map[string]any{
		"product_id":      f.prodA.ID,
		"selection_mode":  "selected",
		"license_ids":     tooMany,
		"selection_token": "v1:token",
		"confirm_count":   len(tooMany),
	})
	code, out = f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(limitBody), nil)
	if code != http.StatusUnprocessableEntity || errCode(out) != "LICENSE_CLEANUP_LIMIT_EXCEEDED" {
		t.Fatalf("over-limit cleanup = %d %v, want 422 LICENSE_CLEANUP_LIMIT_EXCEEDED", code, out)
	}
}

func TestCleanupLicensesAuditFailureRollsBack(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	plan := newCleanupPlan(t, f, 7)
	first, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	second, _ := newCleanupLicense(t, f, plan.ID, model.StatusRevoked, "", nil)
	_ = addCleanupDevice(t, f, first, 1)
	previewBody := fmt.Sprintf(`{"product_id":%q}`, f.prodA.ID)
	token := cleanupSelectionToken(t, f, h, previewBody)

	fn := "fail_cleanup_bulk_audit_" + strings.ReplaceAll(first.ID, "-", "")
	if _, err := f.s.DB.ExecContext(f.ctx, fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'database unavailable'; END $$`, fn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.s.DB.ExecContext(f.ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON audit_logs", fn))
		_, _ = f.s.DB.ExecContext(f.ctx, fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", fn))
	})
	if _, err := f.s.DB.ExecContext(f.ctx, fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON audit_logs FOR EACH ROW
		WHEN (NEW.entity = 'license_cleanup' AND NEW.action = 'cleanup_completed')
		EXECUTE FUNCTION %s()`, fn, fn)); err != nil {
		t.Fatal(err)
	}
	var auditsBefore int
	if err := f.s.DB.NewRaw("SELECT COUNT(*) FROM audit_logs WHERE product_id = ?", f.prodA.ID).Scan(f.ctx, &auditsBefore); err != nil {
		t.Fatalf("count audit rows before failed cleanup: %v", err)
	}

	body, _ := json.Marshal(map[string]any{
		"product_id":      f.prodA.ID,
		"selection_mode":  "all",
		"selection_token": token,
		"confirm_count":   2,
	})
	code, out := f.call(h.CleanupLicenses, http.MethodPost, "/admin/licenses/cleanup", string(body), nil)
	errObj, _ := out["error"].(map[string]any)
	if code != http.StatusInternalServerError || errCode(out) != "INTERNAL_ERROR" ||
		strings.Contains(fmt.Sprint(errObj["message"]), "database unavailable") {
		t.Fatalf("bulk cleanup with failing audit = %d %v, want 500 without trigger detail", code, out)
	}
	var licenses, seats, audits int
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM licenses WHERE id IN (?, ?)", first.ID, second.ID).Scan(f.ctx, &licenses)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM device_seats WHERE license_id = ?", first.ID).Scan(f.ctx, &seats)
	_ = f.s.DB.NewRaw("SELECT COUNT(*) FROM audit_logs WHERE product_id = ?", f.prodA.ID).Scan(f.ctx, &audits)
	if licenses != 2 || seats != 1 || audits != auditsBefore {
		t.Fatalf("failed bulk audit left partial state: licenses=%d seats=%d audits_before=%d audits_after=%d",
			licenses, seats, auditsBefore, audits)
	}
}
