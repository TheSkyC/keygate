package handler

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/pkg/response"
)

// PasswordLogin handles POST /api/v1/auth/password/login. It only signs in
// existing accounts; unlike OTP it never creates a user.
func (h *AuthHandler) PasswordLogin(c *gin.Context) {
	var req struct {
		Email    string `json:"email" binding:"required,email"`
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "email and password are required")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	user, err := h.Store.FindUserByEmail(c, email)
	switch {
	case err == nil:
		if !service.VerifyPassword(user.PasswordHash, req.Password) {
			response.Unauthorized(c, "invalid email or password")
			return
		}
	case errors.Is(err, sql.ErrNoRows):
		// Consume the same password-comparison cost for an unknown address.
		service.VerifyPassword("", req.Password)
		response.Unauthorized(c, "invalid email or password")
		return
	default:
		response.Internal(c, err)
		return
	}

	if err := h.issueSession(c, user); err != nil {
		response.Internal(c, err)
		return
	}
	h.Store.Audit(c, &model.AuditLog{
		Entity: "session", EntityID: user.ID, Action: "login",
		ActorType: "password", ActorID: user.ID, IPAddress: c.ClientIP(),
		Changes: map[string]any{"email": user.Email},
	})
	response.OK(c, gin.H{
		"status": "ok", "email": user.Email, "name": user.Name,
		"is_admin": user.IsAdmin(), "is_system_admin": user.IsSystemAdmin(),
		"role": user.Role, "admin_role": user.EffectiveAdminRole(),
	})
}

// SetPassword handles PUT /api/v1/portal/password. Existing accounts without a
// password can set one after signing in by OTP; accounts that already have one
// must prove the current password. A successful change revokes every prior
// refresh token and issues a replacement for this browser session.
func (h *AuthHandler) SetPassword(c *gin.Context) {
	uid, ok := c.Get("user_id")
	userID, valid := uid.(string)
	if !ok || !valid || userID == "" {
		response.Unauthorized(c, "unauthorized")
		return
	}

	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "new password is required")
		return
	}

	user, err := h.Store.FindUserByID(c, userID)
	if err != nil {
		response.NotFound(c, "user not found")
		return
	}
	if user.PasswordHash != "" {
		if !service.VerifyPassword(user.PasswordHash, req.CurrentPassword) {
			response.Unauthorized(c, "current password is incorrect")
			return
		}
		if service.VerifyPassword(user.PasswordHash, req.NewPassword) {
			response.BadRequest(c, "new password must be different")
			return
		}
	}
	if err := service.ValidatePassword(req.NewPassword); err != nil {
		response.BadRequest(c, err.Error())
		return
	}

	passwordHash, err := service.HashPassword(req.NewPassword)
	if err != nil {
		response.Internal(c, err)
		return
	}
	if err := h.Store.UpdateUserPasswordAndRevokeSessions(c, user.ID, passwordHash); err != nil {
		response.Internal(c, err)
		return
	}
	if err := h.issueSession(c, user); err != nil {
		response.Internal(c, err)
		return
	}

	action := "password_changed"
	if user.PasswordHash == "" {
		action = "password_set"
	}
	h.Store.Audit(c, &model.AuditLog{
		Entity: "user", EntityID: user.ID, Action: action,
		ActorType: "user", ActorID: user.ID, IPAddress: c.ClientIP(),
	})
	response.OK(c, gin.H{"status": "ok", "password_set": true})
}
