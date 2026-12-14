package handler

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCreateLicenseWithAdministratorSuppliedKey(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}
	data := func(out map[string]any) map[string]any {
		d, _ := out["data"].(map[string]any)
		return d
	}
	create := func(keyMode, keyValue, keyTemplate string) (int, map[string]any) {
		body := fmt.Sprintf(
			`{"product_id":%q,"plan_id":%q,"email":%q,"key_mode":%q,"key_value":%q,"key_template":%q}`,
			f.prodA.ID, f.planA.ID, "custom-"+f.suffix+"@example.com", keyMode, keyValue, keyTemplate,
		)
		return f.call(h.CreateLicense, http.MethodPost, "/admin/licenses", body, nil)
	}

	const exact = " free_test-01 "
	code, out := create(licenseKeyModeExact, exact, "")
	if code != http.StatusCreated {
		t.Fatalf("create exact key = %d %v", code, out)
	}
	if got := data(out)["license_key"]; got != "FREE_TEST-01" {
		t.Fatalf("created exact key = %v, want FREE_TEST-01", got)
	}
	l, err := f.s.FindLicenseByKey(f.ctx, "free_test-01")
	if err != nil {
		t.Fatalf("look up exact key: %v", err)
	}
	if got := f.s.DecryptLicenseKey(l); got != "FREE_TEST-01" {
		t.Fatalf("stored exact key = %q, want FREE_TEST-01", got)
	}

	code, out = create(licenseKeyModeExact, exact, "")
	if code != http.StatusConflict || errCode(out) != "LICENSE_KEY_CONFLICT" {
		t.Fatalf("duplicate exact key = %d %v, want 409 LICENSE_KEY_CONFLICT", code, out)
	}

	code, out = create(licenseKeyModeTemplate, "", "single-{batch}-{seq}-{random}")
	if code != http.StatusCreated {
		t.Fatalf("create templated key = %d %v", code, out)
	}
	templated, _ := data(out)["license_key"].(string)
	if !strings.HasPrefix(templated, "SINGLE-") || !strings.Contains(templated, "-0001-") {
		t.Fatalf("templated key = %q, want SINGLE-...-0001-random", templated)
	}

	for name, args := range map[string][3]string{
		"invalid exact characters": {licenseKeyModeExact, "FREE KEY", ""},
		"unknown mode":             {"other", "FREE", ""},
		"random with custom value": {licenseKeyModeRandom, "FREE", ""},
	} {
		code, out = create(args[0], args[1], args[2])
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d %v, want 400", name, code, out)
		}
	}
}
