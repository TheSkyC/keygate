package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/emergency"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const maxEmergencyDurationMinutes = 24 * 60

// ListEmergencySwitches returns active and recent emergency pauses.
// These endpoints are deliberately outside risk policy scopes: an
// emergency pause is an explicit operator decision, not a rule match.
func (h *AdminRiskHandler) ListEmergencySwitches(c *gin.Context) {
	operation := strings.TrimSpace(c.Query("operation"))
	if operation != "" && !emergency.IsValidOperation(operation) {
		response.BadRequest(c, "invalid emergency operation")
		return
	}
	activeOnly := strings.ToLower(strings.TrimSpace(c.Query("active_only"))) == "true"
	page := listPage(c)
	rows, total, err := h.Store.ListEmergencySwitches(c.Request.Context(), store.EmergencySwitchFilter{
		Operation: operation, ActiveOnly: activeOnly, Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	now := time.Now().UTC()
	for _, row := range rows {
		row.Status = row.StatusAt(now)
	}
	listOK(c, "switches", rows, total, page, gin.H{"operations": emergency.AllOperations()})
}

func (h *AdminRiskHandler) ActivateEmergencySwitch(c *gin.Context) {
	var req struct {
		Operation       string `json:"operation"`
		Reason          string `json:"reason"`
		DurationMinutes int    `json:"duration_minutes"`
		Confirm         bool   `json:"confirm"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.Operation = strings.TrimSpace(req.Operation)
	if !emergency.IsValidOperation(req.Operation) {
		response.BadRequest(c, "invalid emergency operation")
		return
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok || reason == "" {
		response.BadRequest(c, "reason is required and must be at most 500 characters")
		return
	}
	if req.DurationMinutes < 1 || req.DurationMinutes > maxEmergencyDurationMinutes {
		response.BadRequest(c, "duration_minutes must be between 1 and 1440")
		return
	}
	if !req.Confirm {
		response.BadRequest(c, "confirm must be true")
		return
	}
	now := time.Now().UTC()
	sw := &model.EmergencySwitch{
		Operation: req.Operation, Reason: reason, StartsAt: now,
		ExpiresAt: now.Add(time.Duration(req.DurationMinutes) * time.Minute),
		CreatedBy: adminID(c), Status: "active",
	}
	if err := h.Store.CreateEmergencySwitch(c.Request.Context(), sw); err != nil {
		if errors.Is(err, store.ErrEmergencySwitchActive) {
			response.Err(c, http.StatusConflict, "EMERGENCY_SWITCH_ACTIVE",
				"this operation already has an active emergency switch")
			return
		}
		response.Internal(c, err)
		return
	}
	h.refreshEmergency(c)
	h.auditRisk(c, "", "emergency_switch", sw.ID, "emergency_switch_activated", map[string]any{
		"operation": sw.Operation, "reason": sw.Reason,
		"expires_at": sw.ExpiresAt, "duration_minutes": req.DurationMinutes,
	})
	response.Created(c, sw)
}

func (h *AdminRiskHandler) RevokeEmergencySwitch(c *gin.Context) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok || reason == "" {
		response.BadRequest(c, "reason is required and must be at most 500 characters")
		return
	}
	sw, err := h.Store.RevokeEmergencySwitch(c.Request.Context(), c.Param("id"), adminID(c), reason)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEmergencySwitchNotFound):
			response.Err(c, http.StatusNotFound, "EMERGENCY_SWITCH_NOT_FOUND", "emergency switch not found")
		case errors.Is(err, store.ErrEmergencySwitchInactive):
			response.Err(c, http.StatusConflict, "EMERGENCY_SWITCH_INACTIVE", "emergency switch is already revoked")
		default:
			response.Internal(c, err)
		}
		return
	}
	sw.Status = sw.StatusAt(time.Now().UTC())
	h.refreshEmergency(c)
	h.auditRisk(c, "", "emergency_switch", sw.ID, "emergency_switch_revoked", map[string]any{
		"operation": sw.Operation, "reason": reason,
	})
	response.OK(c, sw)
}

// refreshEmergency is best-effort: a refresh failure leaves the previous
// snapshot in place and never turns a control-plane error into a pause.
func (h *AdminRiskHandler) refreshEmergency(c *gin.Context) {
	if h.Emergency == nil {
		return
	}
	if err := h.Emergency.Refresh(c.Request.Context()); err != nil {
		c.Error(err)
	}
}
