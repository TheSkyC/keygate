package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/pkg/response"
)

const (
	defaultRiskReportRange = 30 * 24 * time.Hour
	maxRiskReportRange     = 366 * 24 * time.Hour
)

// RiskOperationsReport returns aggregate operational outcomes for a
// selected date range. The report carries no raw IP, device reference,
// license identifier or evidence text, so risk:read is sufficient.
func (h *AdminRiskHandler) OperationsReport(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	from, ok := parseRiskReportBoundary(c.Query("from"), false)
	if !ok {
		response.Err(c, http.StatusBadRequest, "INVALID_TIME",
			"from must be an RFC3339 timestamp or YYYY-MM-DD date")
		return
	}
	to, ok := parseRiskReportBoundary(c.Query("to"), true)
	if !ok {
		response.Err(c, http.StatusBadRequest, "INVALID_TIME",
			"to must be an RFC3339 timestamp or YYYY-MM-DD date")
		return
	}
	now := time.Now().UTC()
	if to == nil {
		to = &now
	}
	if from == nil {
		start := to.Add(-defaultRiskReportRange)
		from = &start
	}
	if !from.Before(*to) {
		response.Err(c, http.StatusBadRequest, "RISK_REPORT_INVALID_RANGE",
			"from must be before to")
		return
	}
	if to.Sub(*from) > maxRiskReportRange {
		response.Err(c, http.StatusBadRequest, "RISK_REPORT_RANGE_TOO_LARGE",
			"report range must not exceed 366 days")
		return
	}
	report, err := h.Store.RiskOperationsReport(c.Request.Context(), productID, *from, *to)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, report)
}

// parseRiskReportBoundary accepts a timestamp or a calendar date. Date-only
// boundaries are UTC days; an end boundary includes the whole selected
// date by returning the following midnight as the exclusive end.
func parseRiskReportBoundary(raw string, dateOnlyEnd bool) (*time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		t = t.UTC()
		return &t, true
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		t = t.UTC()
		if dateOnlyEnd {
			t = t.AddDate(0, 0, 1)
		}
		return &t, true
	}
	return nil, false
}
