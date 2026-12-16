package handler

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
)

func createEmailTestLicense(t *testing.T, f *apiFixture, label string) *model.License {
	t.Helper()
	l := &model.License{
		ProductID:  f.prodA.ID,
		PlanID:     f.planA.ID,
		Email:      "",
		LicenseKey: "KEY-EMAIL-" + label + "-" + f.suffix,
		Status:     model.StatusActive,
	}
	if err := f.s.CreateLicense(f.ctx, l); err != nil {
		t.Fatalf("create empty-email license %s: %v", label, err)
	}
	return l
}

func TestSetLicenseEmailFillsOnlyEmptyEmail(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	l := createEmailTestLicense(t, f, "FILL")
	call := func(id, body string) (int, map[string]any) {
		t.Helper()
		return f.call(h.SetLicenseEmail, http.MethodPatch, "/admin/licenses/"+id+"/email",
			body, nil, gin.Param{Key: "id", Value: id})
	}
	storedEmail := func(id string) string {
		t.Helper()
		var email string
		if err := f.s.DB.NewRaw("SELECT email FROM licenses WHERE id = ?", id).Scan(f.ctx, &email); err != nil {
			t.Fatalf("read stored email for %s: %v", id, err)
		}
		return email
	}

	for name, body := range map[string]string{
		"missing":        `{}`,
		"empty":          `{"email":""}`,
		"blank":          `{"email":"   "}`,
		"null":           `{"email":null}`,
		"invalid":        `{"email":"not-an-email"}`,
		"malformed JSON": `{"email":`,
	} {
		code, out := call(l.ID, body)
		if code != http.StatusBadRequest {
			t.Errorf("%s email = %d %v, want 400", name, code, out)
		}
	}
	if got := storedEmail(l.ID); got != "" {
		t.Fatalf("rejected requests changed the empty email to %q", got)
	}

	if code, out := call("no-such-license", `{"email":"customer@example.com"}`); code != http.StatusNotFound {
		t.Fatalf("unknown license = %d %v, want 404", code, out)
	}

	original := f.licA.Email
	code, out := call(f.licA.ID, `{"email":"replacement@example.com"}`)
	if code != http.StatusConflict || errCode(out) != "EMAIL_ALREADY_SET" {
		t.Fatalf("replace existing email = %d %v, want 409 EMAIL_ALREADY_SET", code, out)
	}
	if got := storedEmail(f.licA.ID); got != original {
		t.Fatalf("conflict changed existing email from %q to %q", original, got)
	}

	const email = "Customer@Example.com"
	code, out = call(l.ID, fmt.Sprintf(`{"email":"  %s  "}`, email))
	if code != http.StatusOK {
		t.Fatalf("fill empty email = %d %v, want 200", code, out)
	}
	data, _ := out["data"].(map[string]any)
	if data["email"] != email {
		t.Fatalf("fill response email = %#v, want %q", data["email"], email)
	}
	if data["license_key_hint"] == "" || data["cleanup"] == nil {
		t.Fatalf("fill response is not the refreshed license detail: %v", data)
	}
	if got := storedEmail(l.ID); got != email {
		t.Fatalf("stored email = %q, want %q", got, email)
	}

	code, out = call(l.ID, `{"email":"second@example.com"}`)
	if code != http.StatusConflict || errCode(out) != "EMAIL_ALREADY_SET" {
		t.Fatalf("fallback fill of populated license = %d %v, want 409 EMAIL_ALREADY_SET", code, out)
	}
	if got := storedEmail(l.ID); got != email {
		t.Fatalf("second fill changed email to %q, want %q", got, email)
	}

	var changesJSON string
	deadline := time.Now().Add(time.Second)
	for {
		_ = f.s.DB.NewRaw(`
			SELECT changes::text
			  FROM audit_logs
			 WHERE entity = 'license'
			   AND entity_id = ?
			   AND action = 'email_filled'
			   AND actor_type = 'admin'`, l.ID).Scan(f.ctx, &changesJSON)
		if changesJSON != "" || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if changesJSON == "" {
		t.Fatal("filling an email did not write an email_filled audit row")
	}
	changes := map[string]any{}
	if err := json.Unmarshal([]byte(changesJSON), &changes); err != nil {
		t.Fatalf("decode email_filled changes: %v", err)
	}
	if changes["email"] != email || changes["previous_email"] != "" {
		t.Fatalf("email_filled changes = %v, want email %q and previous_email empty", changes, email)
	}
	if strings.Contains(changesJSON, l.LicenseKey) {
		t.Fatalf("email_filled audit leaked the license key: %s", changesJSON)
	}

	var queued int
	if err := f.s.DB.NewRaw("SELECT count(*) FROM email_queue WHERE to_addr = ?", email).Scan(f.ctx, &queued); err != nil {
		t.Fatalf("count queued email after fill: %v", err)
	}
	if queued != 0 {
		t.Fatalf("filling an email queued %d messages automatically, want 0", queued)
	}

	// Once filled, the existing resend path accepts the license again.
	t.Cleanup(func() {
		_, _ = f.s.DB.NewRaw("DELETE FROM email_queue WHERE to_addr = ?", email).Exec(f.ctx)
	})
	h.Email = service.NewEmailService("smtp.example.com", "587", "", "", "noreply@example.com", slog.Default(), f.s)
	code, out = f.call(h.ResendLicenseEmail, http.MethodPost, "/admin/licenses/"+l.ID+"/resend-email",
		"", nil, gin.Param{Key: "id", Value: l.ID})
	if code != http.StatusOK {
		t.Fatalf("resend after fill = %d %v, want 200", code, out)
	}
	if err := f.s.DB.NewRaw("SELECT count(*) FROM email_queue WHERE to_addr = ?", email).Scan(f.ctx, &queued); err != nil {
		t.Fatalf("count queued email after resend: %v", err)
	}
	if queued != 1 {
		t.Fatalf("resend after fill queued %d messages, want 1", queued)
	}
}

func TestSetLicenseEmailConcurrentFillsAndProductScope(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	l := createEmailTestLicense(t, f, "RACE")

	wrongProduct := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeLicensesWrite}}
	code, out := f.call(h.SetLicenseEmail, http.MethodPatch, "/admin/licenses/"+l.ID+"/email",
		`{"email":"forbidden@example.com"}`, wrongProduct, gin.Param{Key: "id", Value: l.ID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product email fill = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}
	var stored string
	if err := f.s.DB.NewRaw("SELECT email FROM licenses WHERE id = ?", l.ID).Scan(f.ctx, &stored); err != nil {
		t.Fatalf("read email after scoped refusal: %v", err)
	}
	if stored != "" {
		t.Fatalf("cross-product request changed email to %q", stored)
	}

	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}
	other := createEmailTestLicense(t, f, "SCOPED")
	code, out = f.call(h.SetLicenseEmail, http.MethodPatch, "/admin/licenses/"+other.ID+"/email",
		`{"email":"scoped@example.com"}`, bound, gin.Param{Key: "id", Value: other.ID})
	if code != http.StatusOK {
		t.Fatalf("same-product email fill = %d %v, want 200", code, out)
	}

	const contenders = 8
	type result struct {
		code int
		out  map[string]any
		body string
	}
	results := make(chan result, contenders)
	var wg sync.WaitGroup
	for i := range contenders {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"email":"race-%d@example.com"}`, i)
			code, out := f.call(h.SetLicenseEmail, http.MethodPatch, "/admin/licenses/"+l.ID+"/email",
				body, nil, gin.Param{Key: "id", Value: l.ID})
			results <- result{code: code, out: out, body: body}
		}(i)
	}
	wg.Wait()
	close(results)

	successes, conflicts := 0, 0
	var winnerEmail string
	for res := range results {
		switch {
		case res.code == http.StatusOK:
			successes++
			data, _ := res.out["data"].(map[string]any)
			winnerEmail, _ = data["email"].(string)
		case res.code == http.StatusConflict && errCode(res.out) == "EMAIL_ALREADY_SET":
			conflicts++
		default:
			t.Errorf("concurrent fill = %d %v", res.code, res.out)
		}
	}
	if successes != 1 || conflicts != contenders-1 {
		t.Fatalf("concurrent fills = %d success / %d conflict, want 1 / %d", successes, conflicts, contenders-1)
	}
	if err := f.s.DB.NewRaw("SELECT email FROM licenses WHERE id = ?", l.ID).Scan(f.ctx, &stored); err != nil {
		t.Fatalf("read email after concurrent fills: %v", err)
	}
	if stored == "" || stored != winnerEmail {
		t.Fatalf("stored winner email = %q, response winner = %q", stored, winnerEmail)
	}

	var auditCount int
	deadline := time.Now().Add(time.Second)
	for {
		if err := f.s.DB.NewRaw(`
			SELECT count(*)
			  FROM audit_logs
			 WHERE entity = 'license'
			   AND entity_id = ?
			   AND action = 'email_filled'`, l.ID).Scan(f.ctx, &auditCount); err != nil {
			t.Fatalf("count email_filled audits: %v", err)
		}
		if auditCount > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if auditCount != 1 {
		t.Fatalf("concurrent fills wrote %d email_filled audits, want 1", auditCount)
	}
}
