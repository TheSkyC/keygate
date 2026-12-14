package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestChangeLicenseKey(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	call := func(body string, key *model.APIKey) (int, map[string]any) {
		return f.call(h.ChangeLicenseKey, http.MethodPut, "/admin/licenses/"+f.licA.ID+"/key",
			body, key, gin.Param{Key: "id", Value: f.licA.ID})
	}
	customKey := "FREE_CUSTOM_" + strings.ToUpper(f.licA.ID)

	code, out := call(`{"license_key":" `+strings.ToLower(customKey)+` "}`, nil)
	if code != http.StatusOK {
		t.Fatalf("change key = %d %v", code, out)
	}
	data, _ := out["data"].(map[string]any)
	if data["license_key"] != customKey || data["changed"] != true {
		t.Fatalf("change response = %v", data)
	}
	if _, err := f.s.FindLicenseByKey(f.ctx, f.licA.LicenseKey); err == nil {
		t.Fatal("the old key still opens the license")
	}
	if found, err := f.s.FindLicenseByKey(f.ctx, strings.ToLower(customKey)); err != nil || found.ID != f.licA.ID {
		t.Fatalf("look up custom key: %v", err)
	}

	code, out = call(`{"license_key":"`+customKey+`"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("repeat custom key = %d %v", code, out)
	}
	data, _ = out["data"].(map[string]any)
	if data["changed"] != false || data["devices_removed"] != float64(0) {
		t.Fatalf("repeat response = %v", data)
	}

	code, out = call(`{"license_key":"`+f.licB.LicenseKey+`"}`, nil)
	if code != http.StatusConflict || errCode(out) != "LICENSE_KEY_CONFLICT" {
		t.Fatalf("conflicting key = %d %v, want 409 LICENSE_KEY_CONFLICT", code, out)
	}
	if _, err := f.s.FindLicenseByKey(f.ctx, customKey); err != nil {
		t.Fatalf("a conflicting change moved the original key: %v", err)
	}

	if code, _ = call(`{"license_key":"BAD KEY"}`, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid custom key = %d, want 400", code)
	}
	bound := &model.APIKey{ProductID: f.prodB.ID, Scopes: []string{model.ScopeLicensesWrite}}
	if code, out = call(`{"license_key":"SCOPED"}`, bound); code != http.StatusForbidden {
		t.Fatalf("cross-product key change = %d %v, want 403", code, out)
	}
}
