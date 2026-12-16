package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

type deviceTransferPolicyRequest struct {
	ScopeType          string  `json:"scope_type"`
	ScopeID            string  `json:"scope_id"`
	AllowTransfer      *bool   `json:"allow_transfer"`
	CooldownSeconds    *int    `json:"cooldown_seconds"`
	QuotaLimit         *int    `json:"quota_limit"`
	QuotaWindowMinutes *int    `json:"quota_window_minutes"`
	OverLimitAction    *string `json:"over_limit_action"`
}

func validateDeviceTransferPolicyRequest(req deviceTransferPolicyRequest) (model.DeviceTransferPolicy, bool) {
	out := model.DeviceTransferPolicy{
		ScopeType: strings.TrimSpace(req.ScopeType),
		ScopeID:   strings.TrimSpace(req.ScopeID),
	}
	if !risk.IsValidScope(out.ScopeType, out.ScopeID) {
		return out, false
	}
	if req.AllowTransfer == nil || req.CooldownSeconds == nil || req.QuotaLimit == nil ||
		req.QuotaWindowMinutes == nil || req.OverLimitAction == nil {
		return out, false
	}
	if *req.CooldownSeconds < 0 || *req.CooldownSeconds > 30*24*60*60 {
		return out, false
	}
	if *req.QuotaLimit < 0 || *req.QuotaLimit > 1000 {
		return out, false
	}
	if *req.QuotaWindowMinutes < 1 || *req.QuotaWindowMinutes > 30*24*60 {
		return out, false
	}
	action := strings.TrimSpace(*req.OverLimitAction)
	if action != model.DeviceTransferActionDeny && action != model.DeviceTransferActionReview {
		return out, false
	}
	out.AllowTransfer = *req.AllowTransfer
	out.CooldownSeconds = *req.CooldownSeconds
	out.QuotaLimit = *req.QuotaLimit
	out.QuotaWindowMinutes = *req.QuotaWindowMinutes
	out.OverLimitAction = action
	return out, true
}

func (h *AdminRiskHandler) ListDeviceTransferPolicies(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	planID := strings.TrimSpace(c.Query("plan_id"))
	if planID != "" {
		pid, ok := h.riskScopeProduct(c, risk.ScopePlan, planID)
		if !ok {
			return
		}
		if productID != "" && pid != productID {
			response.Err(c, http.StatusForbidden, "PRODUCT_SCOPE_MISMATCH", "plan does not belong to the selected product")
			return
		}
		productID = pid
	}
	licenseID := strings.TrimSpace(c.Query("license_id"))
	if licenseID != "" {
		pid, ok := h.riskScopeProduct(c, risk.ScopeLicense, licenseID)
		if !ok {
			return
		}
		if productID != "" && pid != productID {
			response.Err(c, http.StatusForbidden, "PRODUCT_SCOPE_MISMATCH", "license does not belong to the selected product")
			return
		}
		productID = pid
	}
	rows, err := h.Store.ListDeviceTransferPolicies(c.Request.Context(), productID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	effective, err := h.Store.EffectiveDeviceTransferPolicy(c.Request.Context(), productID, planID, licenseID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"policies":  response.Array(rows),
		"effective": effective,
		"defaults":  model.DefaultDeviceTransferPolicy(),
		"scopes":    []string{risk.ScopeSystem, risk.ScopeProduct, risk.ScopePlan, risk.ScopeLicense},
	})
}

func (h *AdminRiskHandler) UpsertDeviceTransferPolicy(c *gin.Context) {
	var req deviceTransferPolicyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	p, ok := validateDeviceTransferPolicyRequest(req)
	if !ok {
		response.BadRequest(c, "scope and all device-transfer fields are required; cooldown 0-2592000s, quota 0-1000, window 1-43200m")
		return
	}
	productID, ok := h.guardrailScopeProduct(c, p.ScopeType, p.ScopeID)
	if !ok {
		return
	}
	p.UpdatedBy = adminID(c)
	saved, err := h.Store.UpsertDeviceTransferPolicy(c.Request.Context(), &p)
	if err != nil {
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, productID, "device_transfer_policy", p.ScopeType+":"+p.ScopeID, "device_transfer_policy_updated", map[string]any{
		"scope_type": saved.ScopeType, "scope_id": saved.ScopeID,
		"allow_transfer": saved.AllowTransfer, "cooldown_seconds": saved.CooldownSeconds,
		"quota_limit": saved.QuotaLimit, "quota_window_minutes": saved.QuotaWindowMinutes,
		"over_limit_action": saved.OverLimitAction,
	})
	response.OK(c, saved)
}

func (h *AdminRiskHandler) DeleteDeviceTransferPolicy(c *gin.Context) {
	scopeType := strings.TrimSpace(c.Query("scope_type"))
	scopeID := strings.TrimSpace(c.Query("scope_id"))
	if !risk.IsValidScope(scopeType, scopeID) {
		response.BadRequest(c, "valid scope_type and scope_id are required")
		return
	}
	productID, ok := h.guardrailScopeProduct(c, scopeType, scopeID)
	if !ok {
		return
	}
	if err := h.Store.DeleteDeviceTransferPolicy(c.Request.Context(), scopeType, scopeID); err != nil {
		if errors.Is(err, store.ErrDeviceTransferPolicyNotFound) || errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "DEVICE_TRANSFER_POLICY_NOT_FOUND", "device transfer policy not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, productID, "device_transfer_policy", scopeType+":"+scopeID, "device_transfer_policy_deleted", map[string]any{
		"scope_type": scopeType, "scope_id": scopeID,
	})
	response.OK(c, gin.H{"deleted": true})
}

func (h *AdminRiskHandler) ListDeviceTransfers(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	licenseID := strings.TrimSpace(c.Query("license_id"))
	if licenseID != "" {
		pid, ok := h.riskScopeProduct(c, risk.ScopeLicense, licenseID)
		if !ok {
			return
		}
		if productID != "" && pid != productID {
			response.Err(c, http.StatusForbidden, "PRODUCT_SCOPE_MISMATCH", "license does not belong to the selected product")
			return
		}
		productID = pid
	}
	decision := strings.TrimSpace(c.Query("decision"))
	switch decision {
	case "", model.DeviceTransferDecisionAllowed, model.DeviceTransferDecisionDenied, model.DeviceTransferDecisionReviewRequired:
	default:
		response.BadRequest(c, "invalid device transfer decision")
		return
	}
	page := listPage(c)
	rows, total, err := h.Store.ListDeviceTransferEvents(c.Request.Context(), store.DeviceTransferFilter{
		ProductID: productID, LicenseID: licenseID, Decision: decision,
		Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "transfers", rows, total, page)
}
