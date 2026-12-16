package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/risk"
)

func TestCaptureClientVersion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(CaptureClientVersion())
	var got string
	router.GET("/", func(c *gin.Context) {
		got = risk.ClientVersionFromContext(c.Request.Context())
		c.Status(http.StatusNoContent)
	})

	request := func(version string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if version != "" {
			req.Header.Set(risk.ClientVersionHeader, version)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status = %d", w.Code)
		}
	}

	request("v2.4.1")
	if got != "2.4.1" {
		t.Fatalf("captured version = %q, want 2.4.1", got)
	}
	got = "unchanged"
	request("not-a-version")
	if got != "" {
		t.Fatalf("invalid version reached context: %q", got)
	}
	request("")
	if got != "" {
		t.Fatalf("missing version reached context: %q", got)
	}
}
