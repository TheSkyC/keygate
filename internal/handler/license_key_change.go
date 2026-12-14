package handler

import (
	"database/sql"
	"errors"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

// PUT /api/v1/admin/licenses/:id/key
//
// Replaces a license's key with an administrator-supplied value. The old key
// stops working immediately, and the license's own devices and floating
// sessions are removed. Repeating the current value is a successful no-op.
func (h *AdminHandler) ChangeLicenseKey(c *gin.Context) {
	id := c.Param("id")
	if !h.checkLicenseScope(c, id) {
		return
	}
	var req struct {
		LicenseKey string `json:"license_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key is required")
		return
	}
	key, err := license.NormalizeCustomKey(req.LicenseKey)
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	lic, err := h.Store.FindLicenseByID(c, id)
	if errors.Is(err, sql.ErrNoRows) {
		response.NotFound(c, "license not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}

	key, devices, changed, err := h.Store.ChangeLicenseKey(c, lic.ID, key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.NotFound(c, "license not found")
			return
		}
		if store.IsUniqueViolation(err) {
			response.Conflict(c, "LICENSE_KEY_CONFLICT", "this license key already exists", nil)
			return
		}
		response.Internal(c, err)
		return
	}
	if changed {
		// The audit records that the key changed, never the key itself.
		h.Store.Audit(c.Request.Context(), &model.AuditLog{
			Entity: "license", EntityID: lic.ID, Action: "key_changed",
			ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
			Changes: map[string]any{"devices_removed": len(devices)},
		})
		if h.Webhook != nil {
			for _, a := range devices {
				h.Webhook.Dispatch(c.Request.Context(), lic.ProductID, "license.deactivated", map[string]any{
					"license_id": lic.ID, "identifier": a.Identifier,
				})
			}
		}
	}
	c.Header("Cache-Control", "no-store")
	response.OK(c, gin.H{
		"license_key": key, "devices_removed": len(devices), "changed": changed,
	})
}
