package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
	"github.com/tabloy/keygate/pkg/response"
)

// SetLicenseEmail fills the email on a license that has none.
//
// An existing address is immutable here on purpose: it may own a customer
// portal account, seats, and delivery history. Only the one-way
// empty -> populated transition is safe for this endpoint.
func (h *AdminHandler) SetLicenseEmail(c *gin.Context) {
	id := c.Param("id")
	if !h.checkLicenseScope(c, id) {
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		response.BadRequest(c, "email is required")
		return
	}
	if appErr := apperr.ValidateEmail(req.Email); appErr != nil {
		response.BadRequest(c, appErr.Message)
		return
	}

	if err := h.Store.FillLicenseEmail(c.Request.Context(), id, req.Email); err != nil {
		switch {
		case errors.Is(err, store.ErrLicenseNotFound):
			response.NotFound(c, "license not found")
		case errors.Is(err, store.ErrLicenseEmailAlreadySet):
			response.Err(c, http.StatusConflict, "EMAIL_ALREADY_SET",
				"this license already has an email address")
		default:
			response.Internal(c, err)
		}
		return
	}

	h.Store.Audit(c, &model.AuditLog{
		Entity: "license", EntityID: id, Action: "email_filled",
		ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
		Changes: map[string]any{"email": req.Email, "previous_email": ""},
	})

	l, err := h.Store.FindLicenseByIDWithCounts(c.Request.Context(), id)
	if err != nil {
		response.Internal(c, err)
		return
	}
	out, err := h.licenseDetail(c, l)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, out)
}
