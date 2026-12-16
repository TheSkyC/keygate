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

func validRiskEscalationOperation(operation string) bool {
	switch operation {
	case risk.OperationActivate, risk.OperationSeatClaim, risk.OperationVerify,
		risk.OperationUsage, risk.OperationEntitlement, risk.OperationFloatingCheckout,
		risk.OperationFloatingHeartbeat, risk.OperationDownload, risk.OperationFeed,
		risk.OperationAuthFailure, "":
		return true
	default:
		return false
	}
}

// ListEscalations shows current progressive-response buckets. It is an
// admin-only operational view; IP buckets are narrowed to products that
// have seen that address when a product filter is active.
func (h *AdminRiskHandler) ListEscalations(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	subjectType := strings.TrimSpace(c.Query("subject_type"))
	switch subjectType {
	case "", risk.SubjectLicense, risk.SubjectIP, risk.SubjectDevice:
	default:
		response.BadRequest(c, "subject_type must be license, ip, or device")
		return
	}
	operation := strings.TrimSpace(c.Query("operation"))
	if !validRiskEscalationOperation(operation) {
		response.BadRequest(c, "invalid operation")
		return
	}
	activeOnly := strings.ToLower(strings.TrimSpace(c.Query("active_only"))) != "false"
	page := listPage(c)
	items, total, err := h.Store.ListRiskEscalations(c.Request.Context(), store.RiskEscalationFilter{
		SubjectType: subjectType, SubjectID: strings.TrimSpace(c.Query("subject_id")),
		RuleKey: strings.TrimSpace(c.Query("rule_key")), Operation: operation,
		ProductID: productID, ActiveOnly: activeOnly, Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "escalations", items, total, page)
}

// ResetEscalation clears one counter bucket and optionally revokes the
// automatic restriction it produced. Both actions are audited.
func (h *AdminRiskHandler) ResetEscalation(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	var req struct {
		SubjectType       string `json:"subject_type"`
		SubjectID         string `json:"subject_id"`
		RuleKey           string `json:"rule_key"`
		Operation         string `json:"operation"`
		Reason            string `json:"reason"`
		RevokeRestriction bool   `json:"revoke_restriction"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.SubjectType = strings.TrimSpace(req.SubjectType)
	req.SubjectID = strings.TrimSpace(req.SubjectID)
	req.RuleKey = strings.TrimSpace(req.RuleKey)
	req.Operation = strings.TrimSpace(req.Operation)
	switch req.SubjectType {
	case risk.SubjectLicense, risk.SubjectIP, risk.SubjectDevice:
	default:
		response.BadRequest(c, "subject_type must be license, ip, or device")
		return
	}
	if req.SubjectID == "" || req.RuleKey == "" || !validRiskEscalationOperation(req.Operation) {
		response.BadRequest(c, "subject_id, rule_key, and a valid operation are required")
		return
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok || reason == "" {
		response.BadRequest(c, "reason is required and must be at most 500 characters")
		return
	}
	productID := ""
	switch req.SubjectType {
	case risk.SubjectLicense:
		pid, err := h.Store.GetLicenseProductID(c.Request.Context(), req.SubjectID)
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		if err != nil {
			response.Internal(c, err)
			return
		}
		productID = pid
	case risk.SubjectDevice:
		if prefix, _, found := strings.Cut(req.SubjectID, ":"); found {
			productID = prefix
		}
		if productID == "" {
			response.BadRequest(c, "device subject_id must be product_id:device_ref")
			return
		}
	case risk.SubjectIP:
		// IP escalation buckets can span products. A product-bound key
		// must not clear a cross-product bucket.
		if bound := h.apiKeyBoundProduct(c); bound != "" {
			response.Err(c, http.StatusForbidden, "PRODUCT_SCOPE_MISMATCH", "api_key cannot reset a deployment-wide IP bucket")
			return
		}
	}
	if req.SubjectType != risk.SubjectIP && !requireKeyProductScope(c, productID) {
		return
	}
	previous, err := h.Store.ResetRiskEscalation(c.Request.Context(), req.SubjectType, req.SubjectID, req.RuleKey, req.Operation)
	if errors.Is(err, store.ErrRiskEscalationNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_ESCALATION_NOT_FOUND", "risk escalation state not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	restrictionRevoked := false
	if req.RevokeRestriction && previous.ActiveRestrictionID != "" {
		r, err := h.Store.FindRiskRestriction(c.Request.Context(), previous.ActiveRestrictionID)
		if err != nil && !errors.Is(err, store.ErrRiskRestrictionNotFound) && !errors.Is(err, sql.ErrNoRows) {
			response.Internal(c, err)
			return
		}
		if err == nil && r.Status == "active" {
			updated, revokeErr := h.Store.RevokeRiskRestriction(c.Request.Context(), r.ID, adminID(c), reason)
			if revokeErr != nil && !errors.Is(revokeErr, store.ErrRiskRestrictionInactive) {
				response.Internal(c, revokeErr)
				return
			}
			if revokeErr == nil {
				restrictionRevoked = true
				h.auditRisk(c, productID, "risk_restriction", updated.ID, "risk_restriction_revoked", map[string]any{
					"subject_type": updated.SubjectType, "subject_id": updated.SubjectID,
					"action": updated.Action, "reason": reason, "via": "escalation_reset",
				})
				h.dispatchRiskEvent(c, model.EventRiskRestrictionRevoked, productID, map[string]any{
					"restriction_id": updated.ID, "subject_type": updated.SubjectType,
					"action": updated.Action, "status": updated.Status, "revoked_at": updated.RevokedAt,
				})
			}
		}
	}
	entityID := req.SubjectType + ":" + req.SubjectID + ":" + req.RuleKey + ":" + req.Operation
	h.auditRisk(c, productID, "risk_escalation", entityID, "risk_escalation_reset", map[string]any{
		"subject_type": req.SubjectType, "subject_id": req.SubjectID,
		"rule_key": req.RuleKey, "operation": req.Operation,
		"previous_tier": previous.Tier, "previous_violation_count": previous.ViolationCount,
		"reason": reason, "revoke_restriction": req.RevokeRestriction,
		"restriction_revoked": restrictionRevoked,
	})
	response.OK(c, gin.H{
		"reset": true, "previous": previous, "restriction_revoked": restrictionRevoked,
	})
}
