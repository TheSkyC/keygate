package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func riskAccessContext(authType string) *gin.Context {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/admin/risk", nil)
	if authType != "" {
		c.Set("auth_type", authType)
	}
	return c
}

func TestRiskRequestCapabilities(t *testing.T) {
	session := func(role string, system bool) *gin.Context {
		c := riskAccessContext("session")
		if system {
			c.Set("is_system_admin", true)
			c.Set("admin_role", model.AdminRoleSystem)
		} else {
			c.Set("is_admin", true)
			c.Set("admin_role", role)
		}
		return c
	}
	key := func(scopes ...string) *gin.Context {
		c := riskAccessContext("api_key")
		c.Set("api_key", &model.APIKey{Scopes: scopes})
		return c
	}

	cases := []struct {
		name     string
		c        *gin.Context
		evidence bool
		dispose  bool
		export   bool
	}{
		{name: "system admin", c: session(model.AdminRoleSystem, true), evidence: true, dispose: true, export: true},
		{name: "viewer", c: session(model.AdminRoleRiskViewer, false)},
		{name: "analyst", c: session(model.AdminRoleRiskAnalyst, false), evidence: true, dispose: false},
		{name: "operator", c: session(model.AdminRoleRiskOperator, false), evidence: true, dispose: true},
		{name: "policy admin", c: session(model.AdminRoleRiskPolicy, false)},
		{name: "api key read", c: key(model.ScopeRiskRead)},
		{name: "api key evidence", c: key(model.ScopeRiskEvidenceRead), evidence: true},
		{name: "api key write", c: key(model.ScopeRiskWrite), dispose: true},
		{name: "api key export", c: key(model.ScopeRiskExport), export: true},
		{name: "api key admin", c: key(model.ScopeAdmin), evidence: true, dispose: true, export: true},
		{name: "unauthenticated", c: riskAccessContext("")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := riskRequestHasEvidenceAccess(tc.c); got != tc.evidence {
				t.Fatalf("evidence = %v, want %v", got, tc.evidence)
			}
			if got := riskRequestCanDispose(tc.c); got != tc.dispose {
				t.Fatalf("dispose = %v, want %v", got, tc.dispose)
			}
			if got := riskRequestCanExport(tc.c); got != tc.export {
				t.Fatalf("export = %v, want %v", got, tc.export)
			}
		})
	}
}

func TestRedactedRiskEventClearsRawEvidence(t *testing.T) {
	original := &model.RiskEvent{
		ID: "ev1", ProductID: "prod1", LicenseID: "lic1",
		ActivationID: "act1", DeviceSeatID: "seat1", DeviceRef: "dev-secret",
		IPAddress: "203.0.113.10", RuleKey: "license.distinct_ips",
		Context: map[string]any{"ip": "203.0.113.10"}, DedupeKey: "key",
		InternalReason: "raw internal evidence", ResolutionNote: "raw note",
	}
	got := redactedRiskEvent(original)
	if !got.Redacted {
		t.Fatal("redacted marker not set")
	}
	for name, value := range map[string]string{
		"license_id": got.LicenseID, "activation_id": got.ActivationID,
		"device_seat_id": got.DeviceSeatID, "device_ref": got.DeviceRef,
		"ip_address": got.IPAddress, "dedupe_key": got.DedupeKey,
		"internal_reason": got.InternalReason, "resolution_note": got.ResolutionNote,
	} {
		if value != "" {
			t.Fatalf("%s = %q, want empty", name, value)
		}
	}
	if len(got.Context) != 0 {
		t.Fatalf("context = %v, want empty", got.Context)
	}
	if got.ID != original.ID || got.RuleKey != original.RuleKey {
		t.Fatalf("non-sensitive identity changed: %+v", got)
	}
	if original.IPAddress == "" || len(original.Context) == 0 {
		t.Fatal("redaction mutated the source event")
	}
}
