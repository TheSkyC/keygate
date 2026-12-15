package handler

import (
	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/pkg/response"
)

type UsageHandler struct {
	svc *service.UsageService
}

func NewUsageHandler(svc *service.UsageService) *UsageHandler {
	return &UsageHandler{svc: svc}
}

func (h *UsageHandler) RecordUsage(c *gin.Context) {
	h.recordUsage(c, false)
}

// RecordUsageFromPortal is the customer-portal entry point. Portal routes
// are session-authenticated and exempt from the license IP allowlist, but
// their IP is still recorded for administrator-only audit.
func (h *UsageHandler) RecordUsageFromPortal(c *gin.Context) {
	h.recordUsage(c, true)
}

func (h *UsageHandler) recordUsage(c *gin.Context, fromPortal bool) {
	var req struct {
		LicenseKey string         `json:"license_key" binding:"required"`
		Feature    string         `json:"feature" binding:"required"`
		Quantity   int64          `json:"quantity"`
		Metadata   map[string]any `json:"metadata"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key and feature are required")
		return
	}
	// 0 (omitted) means one unit; a negative number is a client bug,
	// not a refund — silently counting it as 1 would hide that.
	if req.Quantity < 0 {
		response.BadRequest(c, "quantity cannot be negative")
		return
	}

	productID, _ := c.Get("product_id")
	result, err := h.svc.RecordUsage(c.Request.Context(), service.RecordUsageInput{
		LicenseKey:   req.LicenseKey,
		Feature:      req.Feature,
		Quantity:     req.Quantity,
		Metadata:     req.Metadata,
		ProductID:    str(productID),
		IPAddress:    c.ClientIP(),
		PeerIP:       peerIP(c),
		SkipIPPolicy: fromPortal,
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, result)
}

func (h *UsageHandler) GetQuotaStatus(c *gin.Context) {
	h.getQuotaStatus(c, false)
}

// GetQuotaStatusFromPortal is the customer-portal quota-status entry
// point; it is exempt from the license IP allowlist for the same reason
// as RecordUsageFromPortal.
func (h *UsageHandler) GetQuotaStatusFromPortal(c *gin.Context) {
	h.getQuotaStatus(c, true)
}

func (h *UsageHandler) getQuotaStatus(c *gin.Context, fromPortal bool) {
	var req struct {
		LicenseKey string `json:"license_key" binding:"required"`
		Feature    string `json:"feature" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key and feature are required")
		return
	}

	productID, _ := c.Get("product_id")
	var result *service.QuotaStatus
	var err error
	if fromPortal {
		result, err = h.svc.GetQuotaStatusForPortal(c.Request.Context(), req.LicenseKey, req.Feature, str(productID), c.ClientIP(), peerIP(c))
	} else {
		result, err = h.svc.GetQuotaStatusWithIP(c.Request.Context(), req.LicenseKey, req.Feature, str(productID), c.ClientIP(), peerIP(c))
	}
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, result)
}
