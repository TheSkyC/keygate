package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const maxLicenseIPAllowlistNoteRunes = 500

// GetLicenseIPPolicy returns the admin-only IP policy for one license.
func (h *AdminHandler) GetLicenseIPPolicy(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	policy, err := h.Store.GetLicenseIPPolicy(c.Request.Context(), licenseID)
	if errors.Is(err, sql.ErrNoRows) {
		response.NotFound(c, "license not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, policy)
}

// UpdateLicenseIPPolicy changes one or both license-level IP switches.
// The switch update runs under the license row lock; enabling the
// whitelist without any CIDR is refused rather than producing a policy
// that blocks every request.
func (h *AdminHandler) UpdateLicenseIPPolicy(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	var req struct {
		IPWhitelistEnabled       *bool `json:"ip_whitelist_enabled"`
		DeviceSeatIPLimitEnabled *bool `json:"device_seat_ip_limit_enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	if req.IPWhitelistEnabled == nil && req.DeviceSeatIPLimitEnabled == nil {
		response.BadRequest(c, "at least one IP policy field is required")
		return
	}

	change, err := h.Store.UpdateLicenseIPPolicy(c.Request.Context(), licenseID,
		req.IPWhitelistEnabled, req.DeviceSeatIPLimitEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		response.NotFound(c, "license not found")
		return
	}
	if errors.Is(err, store.ErrIPAllowlistEmpty) {
		response.Err(c, http.StatusBadRequest, "IP_ALLOWLIST_EMPTY",
			"add at least one allowlist entry before enabling the IP whitelist")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}

	changes := map[string]any{}
	if change.Before.IPWhitelistEnabled != change.After.IPWhitelistEnabled {
		changes["ip_whitelist_enabled"] = map[string]any{
			"from": change.Before.IPWhitelistEnabled,
			"to":   change.After.IPWhitelistEnabled,
		}
	}
	if change.Before.DeviceSeatIPLimitEnabled != change.After.DeviceSeatIPLimitEnabled {
		changes["device_seat_ip_limit_enabled"] = map[string]any{
			"from": change.Before.DeviceSeatIPLimitEnabled,
			"to":   change.After.DeviceSeatIPLimitEnabled,
		}
	}
	if len(changes) > 0 {
		h.Store.Audit(c, &model.AuditLog{
			Entity: "license", EntityID: licenseID, Action: "ip_policy_updated",
			ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
			Changes: changes,
		})
	}

	policy, err := h.Store.GetLicenseIPPolicy(c.Request.Context(), licenseID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, policy)
}

// AddLicenseIPAllowlist appends a normalized IPv4/IPv6 CIDR to the
// license's whitelist. The entry is inert while the whitelist is off.
func (h *AdminHandler) AddLicenseIPAllowlist(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	var req struct {
		CIDR string `json:"cidr" binding:"required"`
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "cidr is required")
		return
	}
	req.CIDR = strings.TrimSpace(req.CIDR)
	req.Note = strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(req.Note) > maxLicenseIPAllowlistNoteRunes {
		response.BadRequest(c, "note must be at most 500 characters")
		return
	}

	entry, err := h.Store.AddLicenseIPAllowlist(c.Request.Context(), licenseID, req.CIDR, req.Note, adminID(c))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		response.NotFound(c, "license not found")
		return
	case errors.Is(err, store.ErrIPAllowlistInvalidCIDR):
		response.Err(c, http.StatusBadRequest, "IP_ALLOWLIST_INVALID_CIDR",
			"cidr must be a valid IPv4 or IPv6 address or CIDR")
		return
	case errors.Is(err, store.ErrIPAllowlistExists):
		response.Conflict(c, "IP_ALLOWLIST_CONFLICT", "this CIDR is already on the allowlist", nil)
		return
	case err != nil:
		response.Internal(c, err)
		return
	}

	h.Store.Audit(c, &model.AuditLog{
		Entity: "license", EntityID: licenseID, Action: "ip_allowlist_added",
		ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
		Changes: map[string]any{"cidr": entry.CIDR, "note": entry.Note},
	})
	response.Created(c, entry)
}

// DeleteLicenseIPAllowlist removes one entry. Deleting the last enabled
// entry is refused so an administrator cannot accidentally lock the
// whole license out with a click.
func (h *AdminHandler) DeleteLicenseIPAllowlist(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	entry, err := h.Store.DeleteLicenseIPAllowlist(c.Request.Context(), licenseID, c.Param("entry_id"))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		response.NotFound(c, "license not found")
		return
	case errors.Is(err, store.ErrIPAllowlistNotFound):
		response.Err(c, http.StatusNotFound, "IP_ALLOWLIST_NOT_FOUND", "allowlist entry not found")
		return
	case errors.Is(err, store.ErrIPAllowlistEmpty):
		response.Err(c, http.StatusBadRequest, "IP_ALLOWLIST_EMPTY",
			"cannot delete the last allowlist entry while the IP whitelist is enabled")
		return
	case err != nil:
		response.Internal(c, err)
		return
	}

	h.Store.Audit(c, &model.AuditLog{
		Entity: "license", EntityID: licenseID, Action: "ip_allowlist_removed",
		ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
		Changes: map[string]any{"cidr": entry.CIDR, "note": entry.Note},
	})
	response.NoContent(c)
}
