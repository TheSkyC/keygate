package handler

import (
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

var licenseIPActions = map[string]bool{
	model.IPActionActivate:          true,
	model.IPActionVerify:            true,
	model.IPActionDeactivate:        true,
	model.IPActionUsage:             true,
	model.IPActionUsageStatus:       true,
	model.IPActionEntitlement:       true,
	model.IPActionFloatingCheckout:  true,
	model.IPActionFloatingHeartbeat: true,
	model.IPActionFloatingCheckin:   true,
	model.IPActionDownload:          true,
	model.IPActionFeed:              true,
}

// ListLicenseIPActivity returns the per-IP aggregate for one license.
// The route is admin-only and product-scoped like every other
// license-id-bearing admin endpoint.
func (h *AdminHandler) ListLicenseIPActivity(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	ip := strings.TrimSpace(c.Query("ip"))
	if ip != "" {
		normalized, ok := ippolicy.Normalize(ip)
		if !ok {
			response.Err(c, 400, "INVALID_IP", "ip must be a valid IPv4 or IPv6 address")
			return
		}
		ip = normalized
	}
	page := listPage(c)
	items, total, err := h.Store.ListLicenseIPActivity(c.Request.Context(), licenseID, ip, page.Offset, page.Limit)
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "items", items, total, page)
}

// ListLicenseIPEvents returns sampled IP-use and policy-decision detail
// events for one license, newest first.
func (h *AdminHandler) ListLicenseIPEvents(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}

	filter := store.LicenseIPEventFilter{}
	if raw := strings.TrimSpace(c.Query("ip")); raw != "" {
		normalized, ok := ippolicy.Normalize(raw)
		if !ok {
			response.Err(c, 400, "INVALID_IP", "ip must be a valid IPv4 or IPv6 address")
			return
		}
		filter.IPAddress = normalized
	}
	if action := strings.TrimSpace(c.Query("action")); action != "" {
		if !licenseIPActions[action] {
			response.Err(c, 400, "INVALID_ACTION", "unknown license IP action")
			return
		}
		filter.Action = action
	}
	if outcome := strings.TrimSpace(c.Query("outcome")); outcome != "" {
		switch outcome {
		case model.IPOutcomeAllowed, model.IPOutcomeBlocked, model.IPOutcomeFailed:
			filter.Outcome = outcome
		default:
			response.Err(c, 400, "INVALID_OUTCOME", "outcome must be allowed, blocked, or failed")
			return
		}
	}
	var ok bool
	if filter.From, ok = parseIPAuditTime(c.Query("from")); !ok {
		response.Err(c, 400, "INVALID_TIME", "from must be an RFC3339 timestamp or YYYY-MM-DD date")
		return
	}
	if filter.To, ok = parseIPAuditTime(c.Query("to")); !ok {
		response.Err(c, 400, "INVALID_TIME", "to must be an RFC3339 timestamp or YYYY-MM-DD date")
		return
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		response.Err(c, 400, "INVALID_TIME_RANGE", "from must be before to")
		return
	}

	page := listPage(c)
	items, total, err := h.Store.ListLicenseIPEvents(c.Request.Context(), licenseID, filter, page.Offset, page.Limit)
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "items", items, total, page)
}

func parseIPAuditTime(raw string) (*time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return &t, true
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return &t, true
	}
	return nil, false
}
