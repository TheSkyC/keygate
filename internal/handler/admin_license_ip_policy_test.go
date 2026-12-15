package handler

import (
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestAdminLicenseIPPolicyAndAllowlist(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	bound := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeLicensesWrite}}
	policyURL := "/admin/licenses/" + f.licA.ID + "/ip-policy"
	allowURL := "/admin/licenses/" + f.licA.ID + "/ip-allowlist"
	param := gin.Param{Key: "id", Value: f.licA.ID}

	code, out := f.call(h.GetLicenseIPPolicy, http.MethodGet, policyURL, "", bound, param)
	if code != http.StatusOK {
		t.Fatalf("get default IP policy = %d %v", code, out)
	}
	policy := out["data"].(map[string]any)
	if policy["ip_whitelist_enabled"] != false || policy["device_seat_ip_limit_enabled"] != false {
		t.Fatalf("default policy = %v", policy)
	}
	if list, ok := policy["allowlist"].([]any); !ok || len(list) != 0 {
		t.Fatalf("default allowlist = %#v, want []", policy["allowlist"])
	}

	code, out = f.call(h.UpdateLicenseIPPolicy, http.MethodPatch, policyURL,
		`{"ip_whitelist_enabled":true}`, bound, param)
	if code != http.StatusBadRequest || errCode(out) != "IP_ALLOWLIST_EMPTY" {
		t.Fatalf("enable empty allowlist = %d %v, want 400 IP_ALLOWLIST_EMPTY", code, out)
	}

	code, out = f.call(h.AddLicenseIPAllowlist, http.MethodPost, allowURL,
		`{"cidr":"not-a-cidr"}`, bound, param)
	if code != http.StatusBadRequest || errCode(out) != "IP_ALLOWLIST_INVALID_CIDR" {
		t.Fatalf("invalid allowlist = %d %v, want 400 IP_ALLOWLIST_INVALID_CIDR", code, out)
	}

	code, out = f.call(h.AddLicenseIPAllowlist, http.MethodPost, allowURL,
		`{"cidr":"203.0.113.9/24","note":"  office  "}`, bound, param)
	if code != http.StatusCreated {
		t.Fatalf("add allowlist = %d %v", code, out)
	}
	entry := out["data"].(map[string]any)
	if entry["cidr"] != "203.0.113.0/24" || entry["note"] != "office" {
		t.Fatalf("normalized allowlist entry = %v", entry)
	}
	entryID := entry["id"].(string)

	code, out = f.call(h.AddLicenseIPAllowlist, http.MethodPost, allowURL,
		`{"cidr":"203.0.113.9/24"}`, bound, param)
	if code != http.StatusConflict || errCode(out) != "IP_ALLOWLIST_CONFLICT" {
		t.Fatalf("duplicate allowlist = %d %v, want 409 IP_ALLOWLIST_CONFLICT", code, out)
	}

	code, out = f.call(h.UpdateLicenseIPPolicy, http.MethodPatch, policyURL,
		`{"ip_whitelist_enabled":true,"device_seat_ip_limit_enabled":true}`, bound, param)
	if code != http.StatusOK {
		t.Fatalf("enable IP policies = %d %v", code, out)
	}
	policy = out["data"].(map[string]any)
	if policy["ip_whitelist_enabled"] != true || policy["device_seat_ip_limit_enabled"] != true ||
		len(policy["allowlist"].([]any)) != 1 {
		t.Fatalf("enabled policy = %v", policy)
	}

	code, out = f.call(h.GetLicenseIPPolicy, http.MethodGet,
		"/admin/licenses/"+f.licB.ID+"/ip-policy", "", bound,
		gin.Param{Key: "id", Value: f.licB.ID})
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product policy = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}

	deleteURL := allowURL + "/" + entryID
	code, out = f.call(h.DeleteLicenseIPAllowlist, http.MethodDelete, deleteURL, "", bound,
		param, gin.Param{Key: "entry_id", Value: entryID})
	if code != http.StatusBadRequest || errCode(out) != "IP_ALLOWLIST_EMPTY" {
		t.Fatalf("delete last enabled entry = %d %v, want 400 IP_ALLOWLIST_EMPTY", code, out)
	}

	code, out = f.call(h.UpdateLicenseIPPolicy, http.MethodPatch, policyURL,
		`{"ip_whitelist_enabled":false}`, bound, param)
	if code != http.StatusOK {
		t.Fatalf("disable whitelist = %d %v", code, out)
	}
	policy = out["data"].(map[string]any)
	if policy["ip_whitelist_enabled"] != false || policy["device_seat_ip_limit_enabled"] != true {
		t.Fatalf("policy after partial update = %v", policy)
	}

	code, _ = f.call(h.DeleteLicenseIPAllowlist, http.MethodDelete, deleteURL, "", bound,
		param, gin.Param{Key: "entry_id", Value: entryID})
	if code != http.StatusNoContent {
		t.Fatalf("delete allowlist while disabled = %d, want 204", code)
	}

	// Audit writes are asynchronous in the existing store helper; poll
	// so the assertion covers the recorded rows without making the test
	// dependent on scheduler timing.
	wantActions := map[string]bool{
		"ip_policy_updated":    false,
		"ip_allowlist_added":   false,
		"ip_allowlist_removed": false,
	}
	var rows []struct {
		Action  string `bun:"action"`
		Changes string `bun:"changes"`
	}
	for range 80 {
		rows = nil
		if err := f.s.DB.NewRaw(`
			SELECT action, changes::text AS changes
			  FROM audit_logs
			 WHERE entity = 'license' AND entity_id = ?
			   AND action IN ('ip_policy_updated', 'ip_allowlist_added', 'ip_allowlist_removed')`,
			f.licA.ID).Scan(f.ctx, &rows); err == nil {
			for _, row := range rows {
				wantActions[row.Action] = true
			}
			all := true
			for _, seen := range wantActions {
				all = all && seen
			}
			if all {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	for action, seen := range wantActions {
		if !seen {
			t.Fatalf("missing audit action %q; rows = %+v", action, rows)
		}
	}
}
