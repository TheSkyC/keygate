package middleware

import (
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/risk"
)

// CaptureClientVersion reads the optional SDK version header once and
// places a validated, normalized value in the request context. Missing or
// malformed values are ignored so they cannot block a license call.
func CaptureClientVersion() gin.HandlerFunc {
	return func(c *gin.Context) {
		if raw := strings.TrimSpace(c.GetHeader(risk.ClientVersionHeader)); raw != "" {
			if version, ok := risk.NormalizeClientVersion(raw); ok {
				c.Request = c.Request.WithContext(risk.WithClientVersion(c.Request.Context(), version))
			}
		}
		c.Next()
	}
}
