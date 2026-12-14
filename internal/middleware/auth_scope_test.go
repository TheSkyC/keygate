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
