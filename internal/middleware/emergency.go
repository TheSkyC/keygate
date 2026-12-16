package middleware

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/pkg/response"
)

// EmergencyChecker is the read-only interface used on hot routes. The
// service keeps its own snapshot so a guard never adds a database read
// to a public request.
type EmergencyChecker interface {
	Active(operation string) (bool, int)
}

// EmergencyGuard blocks only the named operation while an explicit,
// time-bounded emergency switch is active. A nil checker or unavailable
// snapshot stays open: the control plane must not fail closed on its own.
func EmergencyGuard(checker EmergencyChecker, operation string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if checker != nil {
			if blocked, retryAfter := checker.Active(operation); blocked {
				if retryAfter < 1 {
					retryAfter = 1
				}
				c.Header("Retry-After", strconv.Itoa(retryAfter))
				response.ErrWithDetails(c, http.StatusServiceUnavailable, "SERVICE_PAUSED",
					"this operation is temporarily unavailable",
					map[string]any{"retry_after": retryAfter})
				c.Abort()
				return
			}
		}
		c.Next()
	}
}
