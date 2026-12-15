package handler

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
)

func TestPortalUsageRoutesExemptFromLicenseIPAllowlist(t *testing.T) {
	f := newAPIFixture(t)
	if err := f.s.CreateEntitlement(f.ctx, &model.Entitlement{
		PlanID: f.planA.ID, Feature: "api_calls", ValueType: "quota",
		Value: "100", QuotaPeriod: "monthly",
	}); err != nil {
		t.Fatalf("create entitlement: %v", err)
	}
	if _, err := f.s.AddLicenseIPAllowlist(f.ctx, f.licA.ID, "203.0.113.0/24", "office", "admin"); err != nil {
		t.Fatalf("add allowlist: %v", err)
	}
	enabled := true
	if _, err := f.s.UpdateLicenseIPPolicy(f.ctx, f.licA.ID, &enabled, nil); err != nil {
		t.Fatalf("enable allowlist: %v", err)
	}

	usage := service.NewUsageService(f.s, nil, nil, slog.Default(), 0)
	h := &UsageHandler{svc: usage}
	body := `{"license_key":"` + f.licA.LicenseKey + `","feature":"api_calls"}`
	for _, tc := range []struct {
		name string
		fn   gin.HandlerFunc
		want int
	}{
		{"public usage is allowlisted", h.RecordUsage, http.StatusForbidden},
		{"portal usage is exempt", h.RecordUsageFromPortal, http.StatusOK},
		{"public quota status is allowlisted", h.GetQuotaStatus, http.StatusForbidden},
		{"portal quota status is exempt", h.GetQuotaStatusFromPortal, http.StatusOK},
	} {
		code, out := f.call(tc.fn, http.MethodPost, "/usage", body, nil)
		if code != tc.want {
			t.Fatalf("%s = %d %v, want %d", tc.name, code, out, tc.want)
		}
		if tc.want == http.StatusForbidden && errCode(out) != "IP_NOT_ALLOWED" {
			t.Fatalf("%s error = %d %v, want IP_NOT_ALLOWED", tc.name, code, out)
		}
	}

	// Portal routes are exempt from the allowlist, not from IP auditing.
	summary, total, err := f.s.ListLicenseIPActivity(f.ctx, f.licA.ID, "192.0.2.1", 0, 10)
	if err != nil || total != 1 {
		t.Fatalf("portal usage IP summary = total %d rows %+v err %v", total, summary, err)
	}
	if summary[0].UseCount != 4 || summary[0].BlockedCount != 2 {
		t.Fatalf("portal usage IP aggregate = %+v, want use=4 blocked=2", summary[0])
	}
}
