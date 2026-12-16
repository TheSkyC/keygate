package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
)

func TestRequireScopeLicenseWrite(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tc := range []struct {
		name       string
		authType   string
		isAdmin    bool
		apiKey     *model.APIKey
		wantStatus int
		wantCode   string
	}{
		{
			name:       "unauthenticated",
			wantStatus: http.StatusUnauthorized,
			wantCode:   "UNAUTHORIZED",
		},
		{
			name:       "non-admin session",
			authType:   "session",
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
		},
		{
			name:       "admin session",
			authType:   "session",
			isAdmin:    true,
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "api key without scope",
			authType:   "api_key",
			apiKey:     &model.APIKey{Scopes: []string{}},
			wantStatus: http.StatusForbidden,
			wantCode:   "INSUFFICIENT_SCOPE",
		},
		{
			name:       "licenses write api key",
			authType:   "api_key",
			apiKey:     &model.APIKey{Scopes: []string{model.ScopeLicensesWrite}},
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "admin api key",
			authType:   "api_key",
			apiKey:     &model.APIKey{Scopes: []string{model.ScopeAdmin}},
			wantStatus: http.StatusNoContent,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/api/v1/admin/licenses/:id/device-seats",
				func(c *gin.Context) {
					if tc.authType != "" {
						c.Set("auth_type", tc.authType)
					}
					if tc.isAdmin {
						c.Set("is_admin", true)
					}
					if tc.apiKey != nil {
						c.Set("api_key", tc.apiKey)
					}
					c.Next()
				},
				RequireScope(model.ScopeAdmin, model.ScopeLicensesWrite),
				func(c *gin.Context) {
					c.Status(http.StatusNoContent)
				},
			)

			req := httptest.NewRequest(http.MethodGet,
				"/api/v1/admin/licenses/license-id/device-seats", nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode == "" {
				return
			}

			var envelope struct {
				Success bool `json:"success"`
				Error   *struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode response: %v; body=%s", err, rec.Body.String())
			}
			if envelope.Success || envelope.Error == nil || envelope.Error.Code != tc.wantCode {
				t.Fatalf("error envelope = %+v, want code %q", envelope, tc.wantCode)
			}
		})
	}
}

func TestRequireScopeDelegatedRiskRoles(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cases := []struct {
		name       string
		role       string
		system     bool
		legacy     bool
		apiKey     *model.APIKey
		allowed    []string
		wantStatus int
	}{
		{name: "viewer reads", role: model.AdminRoleRiskViewer, allowed: []string{model.ScopeRiskRead}, wantStatus: http.StatusNoContent},
		{name: "viewer cannot read evidence", role: model.AdminRoleRiskViewer, allowed: []string{model.ScopeRiskEvidenceRead}, wantStatus: http.StatusForbidden},
		{name: "viewer cannot dispose", role: model.AdminRoleRiskViewer, allowed: []string{model.ScopeRiskWrite}, wantStatus: http.StatusForbidden},
		{name: "analyst reads evidence", role: model.AdminRoleRiskAnalyst, allowed: []string{model.ScopeRiskEvidenceRead}, wantStatus: http.StatusNoContent},
		{name: "analyst triages", role: model.AdminRoleRiskAnalyst, allowed: []string{model.ScopeRiskWrite}, wantStatus: http.StatusNoContent},
		{name: "analyst cannot edit policy", role: model.AdminRoleRiskAnalyst, allowed: []string{model.ScopeRiskPolicyWrite}, wantStatus: http.StatusForbidden},
		{name: "operator disposes", role: model.AdminRoleRiskOperator, allowed: []string{model.ScopeRiskWrite}, wantStatus: http.StatusNoContent},
		{name: "policy admin edits policy", role: model.AdminRoleRiskPolicy, allowed: []string{model.ScopeRiskPolicyWrite}, wantStatus: http.StatusNoContent},
		{name: "policy admin sees no evidence", role: model.AdminRoleRiskPolicy, allowed: []string{model.ScopeRiskEvidenceRead}, wantStatus: http.StatusForbidden},
		{name: "policy admin cannot dispose", role: model.AdminRoleRiskPolicy, allowed: []string{model.ScopeRiskWrite}, wantStatus: http.StatusForbidden},
		{name: "system admin passes export", system: true, allowed: []string{model.ScopeRiskExport}, wantStatus: http.StatusNoContent},
		{name: "legacy is_admin passes", legacy: true, allowed: []string{model.ScopeRiskPolicyWrite}, wantStatus: http.StatusNoContent},
		{name: "api key evidence", apiKey: &model.APIKey{Scopes: []string{model.ScopeRiskEvidenceRead}}, allowed: []string{model.ScopeRiskEvidenceRead}, wantStatus: http.StatusNoContent},
		{name: "api key read cannot export", apiKey: &model.APIKey{Scopes: []string{model.ScopeRiskRead}}, allowed: []string{model.ScopeRiskExport}, wantStatus: http.StatusForbidden},
		{name: "api key export", apiKey: &model.APIKey{Scopes: []string{model.ScopeRiskExport}}, allowed: []string{model.ScopeRiskExport}, wantStatus: http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/api/v1/admin/risk/test", func(c *gin.Context) {
				switch {
				case tc.apiKey != nil:
					c.Set("auth_type", "api_key")
					c.Set("api_key", tc.apiKey)
				default:
					c.Set("auth_type", "session")
					if tc.system {
						c.Set("is_system_admin", true)
						c.Set("admin_role", model.AdminRoleSystem)
					}
					if tc.legacy {
						c.Set("is_admin", true)
					}
					if tc.role != "" {
						c.Set("is_admin", true)
						c.Set("admin_role", tc.role)
					}
				}
				c.Next()
			}, RequireScope(tc.allowed...), func(c *gin.Context) {
				c.Status(http.StatusNoContent)
			})

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/risk/test", nil)
			router.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestAdminOnlyRejectsDelegatedRiskRole(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/admin-only", func(c *gin.Context) {
		c.Set("user_id", "u1")
		c.Set("is_admin", true)
		c.Set("admin_role", model.AdminRoleRiskOperator)
		c.Next()
	}, AdminOnly(), func(c *gin.Context) { c.Status(http.StatusNoContent) })

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin-only", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delegated AdminOnly status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
}
