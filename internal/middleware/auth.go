package middleware

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

type Claims struct {
	UserID  string `json:"uid"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	IsAdmin bool   `json:"adm,omitempty"`
	jwt.RegisteredClaims
}

func IssueJWT(secret, userID, email, name string, isAdmin bool, ttl time.Duration) (string, error) {
	claims := Claims{
		UserID:  userID,
		Email:   email,
		Name:    name,
		IsAdmin: isAdmin,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
}

// AdminChecker is the legacy boolean resolver retained for callers that
// only distinguish admin from non-admin users.
type AdminChecker func(ctx context.Context, userID string) bool

// AccessChecker resolves current admin access and delegated role from
// the database on each request. A role change therefore takes effect
// immediately without waiting for the JWT to expire.
type AccessChecker func(ctx context.Context, userID string) model.AdminIdentity

// SessionAuth validates a JWT from the Authorization header or session
// cookie and resolves legacy system-admin status from the database.
func SessionAuth(secret string, adminCheck ...AdminChecker) gin.HandlerFunc {
	var check AdminChecker
	if len(adminCheck) > 0 {
		check = adminCheck[0]
	}
	return sessionAuth(secret, func(ctx context.Context, userID string) model.AdminIdentity {
		isAdmin := false
		if check != nil {
			isAdmin = check(ctx, userID)
		}
		role := ""
		if isAdmin {
			role = model.AdminRoleSystem
		}
		return model.AdminIdentity{IsAdmin: isAdmin, IsSystemAdmin: isAdmin, AdminRole: role}
	})
}

// SessionAuthWithAccess validates a session and attaches both admin-area
// access and the effective delegated role.
func SessionAuthWithAccess(secret string, resolver AccessChecker) gin.HandlerFunc {
	return sessionAuth(secret, resolver)
}

func sessionAuth(secret string, resolver AccessChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := extractBearer(c)
		if raw == "" {
			if cookie, err := c.Cookie("session"); err == nil && cookie != "" {
				raw = cookie
			}
		}
		if raw == "" {
			abortWithError(c, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
			return
		}

		claims := &Claims{}
		tok, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
			return []byte(secret), nil
		})
		if err != nil || !tok.Valid {
			abortWithError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired token")
			return
		}

		c.Set("user_id", claims.UserID)
		c.Set("email", claims.Email)
		c.Set("name", claims.Name)

		identity := model.AdminIdentity{}
		if resolver != nil {
			identity = resolver(c.Request.Context(), claims.UserID)
		} else if claims.IsAdmin {
			identity = model.AdminIdentity{
				IsAdmin: true, IsSystemAdmin: true, AdminRole: model.AdminRoleSystem,
			}
		}
		c.Set("is_admin", identity.IsAdmin)
		c.Set("is_system_admin", identity.IsSystemAdmin)
		c.Set("admin_role", identity.AdminRole)
		c.Next()
	}
}

// SessionOrAPIKey accepts either a programmatic API key or a browser
// session. Route-level RequireScope decides what each credential may do.
func SessionOrAPIKey(secret string, db *store.Store, adminCheck AdminChecker) gin.HandlerFunc {
	return sessionOrAPIKey(db, SessionAuth(secret, adminCheck))
}

// SessionOrAPIKeyWithAccess is SessionOrAPIKey with delegated-role
// resolution for the admin area.
func SessionOrAPIKeyWithAccess(secret string, db *store.Store, resolver AccessChecker) gin.HandlerFunc {
	return sessionOrAPIKey(db, SessionAuthWithAccess(secret, resolver))
}

func sessionOrAPIKey(db *store.Store, sessionMW gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := extractBearer(c)
		if strings.HasPrefix(raw, "kg_live_") {
			_, ak, err := db.FindProductByAPIKey(c.Request.Context(), store.HashAPIKey(raw))
			if err != nil {
				abortWithError(c, http.StatusUnauthorized, "INVALID_API_KEY", "invalid api_key")
				return
			}
			db.TouchAPIKey(ak.ID, c.ClientIP())

			// is_admin stays unset: API-key authority comes only from
			// the explicit scopes checked by RequireScope.
			c.Set("user_id", "apikey:"+ak.ID)
			c.Set("email", "apikey:"+ak.ID)
			c.Set("name", ak.Name)
			c.Set("api_key", ak)
			c.Set("auth_type", "api_key")
			c.Next()
			return
		}
		c.Set("auth_type", "session")
		sessionMW(c)
	}
}

func AdminOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, exists := c.Get("user_id"); !exists {
			abortWithError(c, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
			return
		}
		// `is_admin` without a delegated role is the legacy system-admin
		// context used by older tests and middleware callers.
		if !sessionIsSystemAdmin(c) {
			abortWithError(c, http.StatusForbidden, "FORBIDDEN", "admin required")
			return
		}
		c.Next()
	}
}

// sessionRoleScopes maps delegated risk roles to route capabilities.
// System admins are handled before this table and always pass.
//
//   - risk_viewer: low-sensitivity overview and redacted events only.
//   - risk_analyst: adds raw evidence and event/case triage.
//   - risk_operator: adds time-bounded disposition actions.
//   - risk_policy_admin: adds versioned policy and network-label writes
//     without granting raw evidence or disposition authority.
//
// Export and emergency switches deliberately remain system-admin only.
func sessionRoleScopes(role string) []string {
	switch role {
	case model.AdminRoleRiskViewer:
		return []string{model.ScopeRiskRead}
	case model.AdminRoleRiskAnalyst, model.AdminRoleRiskOperator:
		return []string{model.ScopeRiskRead, model.ScopeRiskEvidenceRead, model.ScopeRiskWrite}
	case model.AdminRoleRiskPolicy:
		return []string{model.ScopeRiskRead, model.ScopeRiskPolicyWrite}
	default:
		return nil
	}
}

func sessionIsSystemAdmin(c *gin.Context) bool {
	if v, _ := c.Get("is_system_admin"); v == true {
		return true
	}
	role, _ := c.Get("admin_role")
	roleName, _ := role.(string)
	if roleName == model.AdminRoleSystem {
		return true
	}
	// Older middleware only populated is_admin; a delegated role is
	// always explicit, so is_admin without a role keeps that legacy
	// meaning without widening delegated sessions.
	if roleName == "" {
		if v, _ := c.Get("is_admin"); v == true {
			return true
		}
	}
	return false
}

func sessionCanAccessScopes(c *gin.Context, allowed []string) bool {
	if sessionIsSystemAdmin(c) {
		return true
	}
	role, _ := c.Get("admin_role")
	roleName, _ := role.(string)
	for _, granted := range sessionRoleScopes(roleName) {
		if slices.Contains(allowed, granted) {
			return true
		}
	}
	return false
}

// RequireScope is the single server-side authorization point for admin
// routes.
//
//   - A session resolves its effective role at request time. System
//     admins pass every route. Delegated risk roles pass only routes
//     whose required capability is in their role's scope set.
//   - An API key passes with `admin` (wildcard) or an explicit matching
//     scope.
//   - Everything else fails closed with 401/403.
func RequireScope(allowed ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.GetString("auth_type") {
		case "session":
			if sessionCanAccessScopes(c, allowed) {
				c.Next()
				return
			}
			abortWithError(c, http.StatusForbidden, "FORBIDDEN", "insufficient admin access")
			return
		case "api_key":
			v, ok := c.Get("api_key")
			if !ok {
				abortWithError(c, http.StatusForbidden, "FORBIDDEN", "missing api key context")
				return
			}
			ak, ok := v.(*model.APIKey)
			if !ok {
				abortWithError(c, http.StatusForbidden, "FORBIDDEN", "missing api key context")
				return
			}
			if slices.Contains(ak.Scopes, model.ScopeAdmin) {
				c.Next()
				return
			}
			for _, want := range allowed {
				if slices.Contains(ak.Scopes, want) {
					c.Next()
					return
				}
			}
			abortWithError(c, http.StatusForbidden, "INSUFFICIENT_SCOPE",
				"api_key is missing a required scope")
		default:
			abortWithError(c, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		}
	}
}
