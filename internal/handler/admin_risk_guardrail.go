package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

type riskGuardrailRequest struct {
	ScopeType                   string `json:"scope_type"`
	ScopeID                     string `json:"scope_id"`
	ProtectInactive             *bool  `json:"protect_inactive"`
	NewLicenseProtectionMinutes *int   `json:"new_license_protection_minutes"`
	MaxAutoDurationMinutes      *int   `json:"max_auto_duration_minutes"`
	AllowManualOverride         *bool  `json:"allow_manual_override"`
}

func validateRiskGuardrailRequest(req riskGuardrailRequest) (model.RiskGuardrail, bool) {
	out := model.RiskGuardrail{
		ScopeType: strings.TrimSpace(req.ScopeType), ScopeID: strings.TrimSpace(req.ScopeID),
	}
	if !risk.IsValidScope(out.ScopeType, out.ScopeID) {
		return out, false
	}
	if req.ProtectInactive == nil || req.NewLicenseProtectionMinutes == nil ||
		req.MaxAutoDurationMinutes == nil || req.AllowManualOverride == nil {
		return out, false
	}
	if *req.NewLicenseProtectionMinutes < 0 || *req.NewLicenseProtectionMinutes > 30*24*60 {
		return out, false
	}
	if *req.MaxAutoDurationMinutes < 1 || *req.MaxAutoDurationMinutes > 90*24*60 {
		return out, false
	}
	out.ProtectInactive = *req.ProtectInactive
	out.NewLicenseProtectionMinutes = *req.NewLicenseProtectionMinutes
	out.MaxAutoDurationMinutes = *req.MaxAutoDurationMinutes
	out.AllowManualOverride = *req.AllowManualOverride
	return out, true
}

func (h *AdminRiskHandler) guardrailScopeProduct(c *gin.Context, scopeType, scopeID string) (string, bool) {
	if scopeType == risk.ScopeSystem {
		if !requireKeyProductScope(c, "") {
			return "", false
		}
		return "", true
	}
	return h.riskScopeProduct(c, scopeType, scopeID)
}

// ListGuardrails returns configured overrides plus the effective values
// for the selected product/plan/license. Defaults are always included so
// the UI can explain why an empty table still protects inactive licences.
func (h *AdminRiskHandler) ListGuardrails(c *gin.Context) {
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
	rows, err := h.Store.ListRiskGuardrails(c.Request.Context(), productID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	effective := service.DefaultRiskGuardrail()
	if h.Risk != nil {
		effective = h.Risk.EffectiveGuardrail(c.Request.Context(), productID, planID, licenseID)
	}
	response.OK(c, gin.H{
		"guardrails": response.Array(rows),
		"effective":  effective,
		"defaults":   service.DefaultRiskGuardrail(),
		"scopes":     []string{risk.ScopeSystem, risk.ScopeProduct, risk.ScopePlan, risk.ScopeLicense},
	})
}

// UpsertGuardrail replaces one scope's complete guardrail row. Omitted
// fields are rejected so a partial client cannot accidentally widen an
// effective guardrail to permissive defaults.
func (h *AdminRiskHandler) UpsertGuardrail(c *gin.Context) {
	var req riskGuardrailRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	g, ok := validateRiskGuardrailRequest(req)
	if !ok {
		response.BadRequest(c, "scope and all guardrail fields are required; protection must be 0-43200 minutes and max automatic duration 1-129600 minutes")
		return
	}
	productID, ok := h.guardrailScopeProduct(c, g.ScopeType, g.ScopeID)
	if !ok {
		return
	}
	g.UpdatedBy = adminID(c)
	saved, err := h.Store.UpsertRiskGuardrail(c.Request.Context(), &g)
	if err != nil {
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_guardrail", g.ScopeType+":"+g.ScopeID, "risk_guardrail_updated", map[string]any{
		"scope_type": saved.ScopeType, "scope_id": saved.ScopeID,
		"protect_inactive":               saved.ProtectInactive,
		"new_license_protection_minutes": saved.NewLicenseProtectionMinutes,
		"max_auto_duration_minutes":      saved.MaxAutoDurationMinutes,
		"allow_manual_override":          saved.AllowManualOverride,
	})
	response.OK(c, saved)
}

// DeleteGuardrail removes one explicit row, restoring inherited values.
// The built-in defaults remain active even when every row is deleted.
func (h *AdminRiskHandler) DeleteGuardrail(c *gin.Context) {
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
	if err := h.Store.DeleteRiskGuardrail(c.Request.Context(), scopeType, scopeID); err != nil {
		if errors.Is(err, store.ErrRiskGuardrailNotFound) || errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "RISK_GUARDRAIL_NOT_FOUND", "risk guardrail not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_guardrail", scopeType+":"+scopeID, "risk_guardrail_deleted", map[string]any{
		"scope_type": scopeType, "scope_id": scopeID,
	})
	response.OK(c, gin.H{"deleted": true})
}
