package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

type emergencyStub map[string]int

func (s emergencyStub) Active(operation string) (bool, int) {
	seconds, ok := s[operation]
	return ok, seconds
}

func TestEmergencyGuardBlocksOnlyNamedOperation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	called := false
	r := gin.New()
	r.POST("/verify", EmergencyGuard(emergencyStub{"verify": 42}, "verify"), func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})
	r.POST("/activate", EmergencyGuard(emergencyStub{"verify": 42}, "activate"), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/verify", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("paused verify = %d, want 503", w.Code)
	}
	if w.Header().Get("Retry-After") != "42" {
		t.Fatalf("Retry-After = %q, want 42", w.Header().Get("Retry-After"))
	}
	if called {
		t.Fatal("paused route reached its handler")
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	e, _ := out["error"].(map[string]any)
	if e["code"] != "SERVICE_PAUSED" {
		t.Fatalf("error code = %v, want SERVICE_PAUSED", e["code"])
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/activate", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("other operation = %d, want 204", w.Code)
	}
}

func TestEmergencyGuardStaysOpenWithoutChecker(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/ok", EmergencyGuard(nil, "verify"), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("nil checker = %d, want 204", w.Code)
	}
}
