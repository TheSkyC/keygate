package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestCreateLicenseBatch(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	data := func(out map[string]any) map[string]any {
		d, _ := out["data"].(map[string]any)
		return d
	}
	create := func(body string) (int, map[string]any) {
		return f.call(h.CreateLicenseBatch, http.MethodPost, "/admin/licenses/batch", body, nil)
	}
	createIdempotent := func(body, idempotencyKey string) (int, map[string]any) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/admin/licenses/batch", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Request.Header.Set("Idempotency-Key", idempotencyKey)
		h.CreateLicenseBatch(c)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	body := fmt.Sprintf(
		`{"product_id":%q,"plan_id":%q,"count":12,"key_mode":"template","key_template":"FREE-{batch}-{seq}","email_mode":"random","email_domain":"hyw2.com","notes":"渠道：测试"}`,
		f.prodA.ID, f.planA.ID,
	)
	code, out := create(body)
	if code != http.StatusCreated {
		t.Fatalf("create batch = %d %v", code, out)
	}
	created := data(out)
	if created["requested_count"] != float64(12) || created["created_count"] != float64(12) {
		t.Fatalf("batch counts = %v %v", created["requested_count"], created["created_count"])
	}
	batchID, _ := created["batch_id"].(string)
	if batchID == "" {
		t.Fatal("batch response has no batch_id")
	}
	items, _ := created["licenses"].([]any)
	if len(items) != 12 {
		t.Fatalf("batch returned %d licenses, want 12", len(items))
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		row, _ := item.(map[string]any)
		key, _ := row["license_key"].(string)
		if !strings.HasPrefix(key, "FREE-") || strings.Contains(key, "{") {
			t.Fatalf("batch key = %q", key)
		}
		if seen[key] {
			t.Fatalf("duplicate batch key %q", key)
		}
		seen[key] = true
		if email, _ := row["email"].(string); !strings.HasPrefix(email, "kg-") || !strings.HasSuffix(email, "@hyw2.com") {
			t.Fatalf("batch email = %q", email)
		}
		if row["notes"] != "渠道：测试" || row["batch_id"] != batchID {
			t.Fatalf("batch metadata = %v", row)
		}
	}
	var stored int
	if err := f.s.DB.NewSelect().Table("licenses").Where("batch_id = ?", batchID).ColumnExpr("count(*)").Scan(f.ctx, &stored); err != nil {
		t.Fatalf("count stored batch licenses: %v", err)
	}
	if stored != 12 {
		t.Fatalf("stored batch licenses = %d, want 12", stored)
	}
	var batchRows int
	if err := f.s.DB.NewSelect().Table("license_batches").Where("id = ?", batchID).ColumnExpr("count(*)").Scan(f.ctx, &batchRows); err != nil {
		t.Fatalf("find batch row: %v", err)
	}
	if batchRows != 1 {
		t.Fatalf("batch rows = %d, want 1", batchRows)
	}

	idempotentBody := fmt.Sprintf(
		`{"product_id":%q,"plan_id":%q,"count":3,"key_mode":"template","key_template":"IDEM-{batch}-{seq}","email_domain":"hyw2.com"}`,
		f.prodA.ID, f.planA.ID,
	)
	code, first := createIdempotent(idempotentBody, "batch-idem-"+f.suffix)
	if code != http.StatusCreated {
		t.Fatalf("first idempotent batch = %d %v", code, first)
	}
	if data(first)["missing_count"] != float64(0) {
		t.Fatalf("first batch missing_count = %v, want 0", data(first)["missing_count"])
	}
	code, replay := createIdempotent(idempotentBody, "batch-idem-"+f.suffix)
	if code != http.StatusCreated {
		t.Fatalf("replayed batch = %d %v", code, replay)
	}
	if data(first)["batch_id"] != data(replay)["batch_id"] {
		t.Fatalf("idempotent replay changed batch id: %v vs %v", data(first)["batch_id"], data(replay)["batch_id"])
	}
	idempotentBatchID, _ := data(first)["batch_id"].(string)
	if idempotentBatchID == "" {
		t.Fatalf("idempotent batch response has no batch_id: %v", data(first))
	}
	if got := len(data(replay)["licenses"].([]any)); got != 3 {
		t.Fatalf("replayed batch returned %d licenses, want 3", got)
	}
	if data(replay)["missing_count"] != float64(0) {
		t.Fatalf("complete replay missing_count = %v, want 0", data(replay)["missing_count"])
	}

	firstLicense, _ := data(first)["licenses"].([]any)[0].(map[string]any)
	deletedLicenseID, _ := firstLicense["id"].(string)
	if deletedLicenseID == "" {
		t.Fatalf("first batch license has no id: %v", firstLicense)
	}
	if _, err := f.s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("status = ?", model.StatusRevoked).
		Where("id = ?", deletedLicenseID).
		Exec(f.ctx); err != nil {
		t.Fatalf("mark batch license deleted: %v", err)
	}
	code, deleted := f.call(h.DeleteLicense, http.MethodDelete, "/admin/licenses/"+deletedLicenseID, "", nil,
		gin.Param{Key: "id", Value: deletedLicenseID})
	if code != http.StatusOK {
		t.Fatalf("delete one batch license = %d %v", code, deleted)
	}
	code, replayAfterDelete := createIdempotent(idempotentBody, "batch-idem-"+f.suffix)
	if code != http.StatusCreated {
		t.Fatalf("replay after batch deletion = %d %v", code, replayAfterDelete)
	}
	if data(replayAfterDelete)["requested_count"] != float64(3) ||
		data(replayAfterDelete)["created_count"] != float64(2) ||
		data(replayAfterDelete)["missing_count"] != float64(1) {
		t.Fatalf("partial batch replay counts = %v", data(replayAfterDelete))
	}
	if got := len(data(replayAfterDelete)["licenses"].([]any)); got != 2 {
		t.Fatalf("partial batch replay returned %d licenses, want 2", got)
	}
	var storedAfterDelete int
	if err := f.s.DB.NewSelect().Table("licenses").Where("batch_id = ?", idempotentBatchID).ColumnExpr("count(*)").Scan(f.ctx, &storedAfterDelete); err != nil {
		t.Fatalf("count batch licenses after delete: %v", err)
	}
	if storedAfterDelete != 2 {
		t.Fatalf("idempotent replay recreated deleted licenses: stored=%d, want 2", storedAfterDelete)
	}
	code, conflict := createIdempotent(strings.Replace(idempotentBody, `"count":3`, `"count":2`, 1), "batch-idem-"+f.suffix)
	if code != http.StatusUnprocessableEntity || errCode(conflict) != "IDEMPOTENCY_KEY_CONFLICT" {
		t.Fatalf("idempotency body conflict = %d %v, want 422 IDEMPOTENCY_KEY_CONFLICT", code, conflict)
	}

	exact := fmt.Sprintf(
		`{"product_id":%q,"plan_id":%q,"count":1,"key_mode":"exact","key_value":"batch-free-%s","email_mode":"random","email_domain":"hyw2.com"}`,
		f.prodA.ID, f.planA.ID, f.suffix,
	)
	if code, out = create(exact); code != http.StatusCreated {
		t.Fatalf("create exact batch = %d %v", code, out)
	}
	if code, out = create(exact); code != http.StatusConflict || errCode(out) != "LICENSE_KEY_CONFLICT" {
		t.Fatalf("duplicate exact batch = %d %v, want 409 LICENSE_KEY_CONFLICT", code, out)
	}

	for name, body := range map[string]string{
		"exact count above one": fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"count":2,"key_mode":"exact","key_value":"ONE","email_domain":"hyw2.com"}`,
			f.prodA.ID, f.planA.ID),
		"template repeats within batch": fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"count":2,"key_mode":"template","key_template":"SAME-{batch}","email_domain":"hyw2.com"}`,
			f.prodA.ID, f.planA.ID),
		"mail unsupported": fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"count":1,"send_email":true,"email_domain":"hyw2.com"}`,
			f.prodA.ID, f.planA.ID),
		"unknown email mode": fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"count":1,"email_mode":"exact","email_domain":"hyw2.com"}`,
			f.prodA.ID, f.planA.ID),
		"count above maximum": fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"count":501,"email_domain":"hyw2.com"}`,
			f.prodA.ID, f.planA.ID),
	} {
		code, out = create(body)
		if name == "template repeats within batch" {
			if code != http.StatusConflict || errCode(out) != "DUPLICATE_KEY_IN_BATCH" {
				t.Errorf("%s = %d %v, want 409 DUPLICATE_KEY_IN_BATCH", name, code, out)
			}
			continue
		}
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d %v, want 400", name, code, out)
		}
	}
}

func TestCreateLicenseBatchEmailModes(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	create := func(body string) (int, map[string]any) {
		return f.call(h.CreateLicenseBatch, http.MethodPost, "/admin/licenses/batch", body, nil)
	}
	data := func(out map[string]any) map[string]any {
		d, _ := out["data"].(map[string]any)
		return d
	}
	storedSummaries := func(batchID string) (total, empty, random int) {
		t.Helper()
		if err := f.s.DB.NewRaw(
			"SELECT count(*), count(*) FILTER (WHERE email = ''), count(*) FILTER (WHERE email LIKE 'kg-%@example.com') FROM licenses WHERE batch_id = ?",
			batchID,
		).Scan(f.ctx, &total, &empty, &random); err != nil {
			t.Fatalf("read batch email summaries: %v", err)
		}
		return total, empty, random
	}

	base := fmt.Sprintf(`"product_id":%q,"plan_id":%q`, f.prodA.ID, f.planA.ID)

	code, out := create(fmt.Sprintf(`{%s,"count":3,"email_mode":"none"}`, base))
	if code != http.StatusCreated {
		t.Fatalf("none email mode = %d %v, want 201", code, out)
	}
	if got := data(out)["licenses"].([]any); len(got) != 3 {
		t.Fatalf("none email mode returned %d licenses, want 3", len(got))
	}
	for _, item := range data(out)["licenses"].([]any) {
		row := item.(map[string]any)
		if email, ok := row["email"]; !ok || email != "" {
			t.Fatalf("none email mode row email = %#v, want empty string", email)
		}
	}
	batchID, _ := data(out)["batch_id"].(string)
	if total, empty, random := storedSummaries(batchID); total != 3 || empty != 3 || random != 0 {
		t.Fatalf("stored none-mode batch = total %d empty %d random %d, want 3/3/0", total, empty, random)
	}

	// Omitting both mode and domain is the new default no-email path.
	code, out = create(fmt.Sprintf(`{%s,"count":2}`, base))
	if code != http.StatusCreated {
		t.Fatalf("omitted email mode = %d %v, want 201", code, out)
	}
	batchID, _ = data(out)["batch_id"].(string)
	if total, empty, random := storedSummaries(batchID); total != 2 || empty != 2 || random != 0 {
		t.Fatalf("stored omitted-mode batch = total %d empty %d random %d, want 2/2/0", total, empty, random)
	}

	// Existing callers that omit email_mode but send a domain remain random.
	code, out = create(fmt.Sprintf(`{%s,"count":2,"email_domain":"example.com"}`, base))
	if code != http.StatusCreated {
		t.Fatalf("legacy random email request = %d %v, want 201", code, out)
	}
	batchID, _ = data(out)["batch_id"].(string)
	if total, empty, random := storedSummaries(batchID); total != 2 || empty != 0 || random != 2 {
		t.Fatalf("stored legacy random batch = total %d empty %d random %d, want 2/0/2", total, empty, random)
	}

	for name, body := range map[string]string{
		"none with domain":           fmt.Sprintf(`{%s,"count":1,"email_mode":"none","email_domain":"example.com"}`, base),
		"random without domain":      fmt.Sprintf(`{%s,"count":1,"email_mode":"random"}`, base),
		"random with invalid domain": fmt.Sprintf(`{%s,"count":1,"email_mode":"random","email_domain":"not a domain"}`, base),
	} {
		code, out = create(body)
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d %v, want 400", name, code, out)
		}
	}
}
