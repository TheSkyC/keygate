package handler

import (
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	minRiskRestrictionDuration = time.Minute
	maxRiskRestrictionDuration = 90 * 24 * time.Hour
	maxRiskSignalAge           = 30 * 24 * time.Hour
	maxRiskSignalContextBytes  = 4096
	maxRiskExportRows          = 10000
)

var riskEmailPattern = regexp.MustCompile(`(?i)[a-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+`)

type riskRestrictionRequest struct {
	SubjectType       string     `json:"subject_type"`
	SubjectID         string     `json:"subject_id"`
	ProductID         string     `json:"product_id"`
	Action            string     `json:"action"`
	Reason            string     `json:"reason"`
	ExpiresAt         *time.Time `json:"expires_at"`
	DurationSeconds   int64      `json:"duration_seconds"`
	OverrideGuardrail bool       `json:"override_guardrail"`
}

func (h *AdminRiskHandler) apiKeyBoundProduct(c *gin.Context) string {
	v, ok := c.Get("api_key")
	if !ok {
		return ""
	}
	ak, ok := v.(*model.APIKey)
	if !ok || ak == nil {
		return ""
	}
	return ak.ProductID
}

func riskBoundProductFilter(c *gin.Context, requested string) (string, bool) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(requested))
	if !ok {
		return "", false
	}
	return productID, true
}

func parseRiskRestrictionExpiry(req riskRestrictionRequest, now time.Time) (time.Time, bool) {
	if req.ExpiresAt != nil {
		expires := req.ExpiresAt.UTC()
		if !expires.After(now) || expires.Sub(now) > maxRiskRestrictionDuration {
			return time.Time{}, false
		}
		return expires, true
	}
	if req.DurationSeconds <= 0 {
		return time.Time{}, false
	}
	d := time.Duration(req.DurationSeconds) * time.Second
	if d < minRiskRestrictionDuration || d > maxRiskRestrictionDuration {
		return time.Time{}, false
	}
	return now.Add(d), true
}

func (h *AdminRiskHandler) resolveRestrictionSubject(c *gin.Context, req riskRestrictionRequest, defaultType, defaultID, defaultProductID string) (string, string, string, bool) {
	subjectType := strings.TrimSpace(req.SubjectType)
	if subjectType == "" {
		subjectType = defaultType
	}
	subjectID := strings.TrimSpace(req.SubjectID)
	if subjectID == "" {
		subjectID = strings.TrimSpace(defaultID)
	}
	productID := strings.TrimSpace(req.ProductID)
	if productID == "" {
		productID = strings.TrimSpace(defaultProductID)
	}
	switch subjectType {
	case risk.SubjectLicense:
		if subjectID == "" {
			response.BadRequest(c, "subject_id is required")
			return "", "", "", false
		}
		lic, err := h.Store.FindLicenseByID(c.Request.Context(), subjectID)
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return "", "", "", false
		}
		if err != nil {
			response.Internal(c, err)
			return "", "", "", false
		}
		if productID != "" && productID != lic.ProductID {
			response.BadRequest(c, "product_id does not match the license")
			return "", "", "", false
		}
		if !requireKeyProductScope(c, lic.ProductID) {
			return "", "", "", false
		}
		return subjectType, lic.ID, lic.ProductID, true
	case risk.SubjectIP:
		if subjectID == "" {
			response.BadRequest(c, "subject_id is required")
			return "", "", "", false
		}
		ip, ok := ippolicy.Normalize(subjectID)
		if !ok {
			response.Err(c, http.StatusBadRequest, "INVALID_IP", "subject_id must be a valid IPv4 or IPv6 address")
			return "", "", "", false
		}
		// IP restrictions are deployment-wide by schema. A product-bound
		// API key must not create a global block as a side effect.
		if bound := h.apiKeyBoundProduct(c); bound != "" {
			response.Err(c, http.StatusForbidden, "PRODUCT_SCOPE_MISMATCH", "api_key is bound to a different product")
			return "", "", "", false
		}
		return subjectType, ip, "", true
	case risk.SubjectDevice:
		if subjectID == "" {
			response.BadRequest(c, "subject_id is required")
			return "", "", "", false
		}
		ref := subjectID
		if prefix, rest, found := strings.Cut(subjectID, ":"); found {
			if prefix == "" || rest == "" {
				response.BadRequest(c, "device subject_id must be product_id:device_ref")
				return "", "", "", false
			}
			if productID != "" && productID != prefix {
				response.BadRequest(c, "product_id does not match the device subject")
				return "", "", "", false
			}
			productID = prefix
			ref = rest
		}
		if productID == "" {
			response.BadRequest(c, "product_id is required for device restrictions")
			return "", "", "", false
		}
		if !requireKeyProductScope(c, productID) {
			return "", "", "", false
		}
		if utf8.RuneCountInString(ref) > 256 {
			response.BadRequest(c, "device_ref is too long")
			return "", "", "", false
		}
		return subjectType, productID + ":" + ref, productID, true
	case risk.SubjectActivation:
		if subjectID == "" {
			response.BadRequest(c, "subject_id is required")
			return "", "", "", false
		}
		pid, err := h.Store.GetActivationProductID(c.Request.Context(), subjectID)
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "ACTIVATION_NOT_FOUND", "activation not found")
			return "", "", "", false
		}
		if err != nil {
			response.Internal(c, err)
			return "", "", "", false
		}
		if productID != "" && productID != pid {
			response.BadRequest(c, "product_id does not match the activation")
			return "", "", "", false
		}
		if !requireKeyProductScope(c, pid) {
			return "", "", "", false
		}
		return subjectType, subjectID, pid, true
	default:
		response.BadRequest(c, "subject_type must be license, ip, device, or activation")
		return "", "", "", false
	}
}

func (h *AdminRiskHandler) createRestriction(c *gin.Context, req riskRestrictionRequest, defaultType, defaultID, defaultProductID string) {
	req.Action = strings.TrimSpace(req.Action)
	if !validRiskRestrictionAction(req.Action) {
		response.BadRequest(c, "action must be throttle, require_review, block_activation, block_seat_claim, block_verify, or block_download")
		return
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok || reason == "" {
		response.BadRequest(c, "reason is required and must be at most 500 characters")
		return
	}
	subjectType, subjectID, productID, ok := h.resolveRestrictionSubject(c, req, defaultType, defaultID, defaultProductID)
	if !ok {
		return
	}
	expiresAt, ok := parseRiskRestrictionExpiry(req, time.Now().UTC())
	if !ok {
		response.BadRequest(c, "expires_at or duration_seconds is required (between 1 minute and 90 days)")
		return
	}
	guardrailOverride := false
	if h.Risk != nil {
		guardrail, err := h.Risk.CheckManualRestriction(c.Request.Context(), subjectType, subjectID, req.OverrideGuardrail)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			} else {
				response.Internal(c, err)
			}
			return
		}
		if !guardrail.Allowed {
			response.ErrWithDetails(c, http.StatusConflict, "RISK_GUARDRAIL_BLOCKED",
				"risk restriction guardrail requires an explicit manual override",
				map[string]any{"reason": guardrail.Reason, "override_allowed": guardrail.Guardrail.AllowManualOverride})
			return
		}
		guardrailOverride = guardrail.OverrideUsed
	}
	restriction := &model.RiskRestriction{
		SubjectType: subjectType, SubjectID: subjectID, Action: req.Action,
		Reason: reason, Source: "manual", GuardrailOverride: guardrailOverride,
		ExpiresAt: expiresAt, CreatedBy: adminID(c),
	}
	if err := h.Store.CreateRiskRestriction(c.Request.Context(), restriction); err != nil {
		if errors.Is(err, store.ErrRiskRestrictionExists) {
			response.Err(c, http.StatusConflict, "RISK_RESTRICTION_CONFLICT", "an active restriction for this subject and action already exists")
			return
		}
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, productID, "risk_restriction", restriction.ID, "risk_restriction_created", map[string]any{
		"subject_type": restriction.SubjectType, "subject_id": restriction.SubjectID,
		"action": restriction.Action, "reason": restriction.Reason,
		"expires_at": restriction.ExpiresAt, "source": restriction.Source,
		"guardrail_override": restriction.GuardrailOverride,
	})
	h.dispatchRiskEvent(c, model.EventRiskRestrictionApplied, productID, map[string]any{
		"restriction_id": restriction.ID, "subject_type": restriction.SubjectType,
		"action": restriction.Action, "source": restriction.Source,
		"status": restriction.Status, "expires_at": restriction.ExpiresAt,
	})
	response.Created(c, restriction)
}

// CreateIPAction creates a time-bounded manual disposition from the IP
// profile. The path IP is the default subject; a caller may name a
// license/device/activation explicitly, but never bypasses product scope.
func (h *AdminRiskHandler) CreateIPAction(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	ip, ok := ippolicy.Normalize(c.Param("ip"))
	if !ok {
		response.Err(c, http.StatusBadRequest, "INVALID_IP", "ip must be a valid IPv4 or IPv6 address")
		return
	}
	var req riskRestrictionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	h.createRestriction(c, req, risk.SubjectIP, ip, "")
}

func (h *AdminRiskHandler) deviceProduct(c *gin.Context, requested string) (string, bool) {
	productID, ok := riskBoundProductFilter(c, requested)
	if !ok {
		return "", false
	}
	if productID == "" {
		response.BadRequest(c, "product_id is required for device operations")
		return "", false
	}
	if _, err := h.Store.FindProductByID(c.Request.Context(), productID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.BadRequest(c, "product_id does not exist")
			return "", false
		}
		response.Internal(c, err)
		return "", false
	}
	return productID, true
}

func (h *AdminRiskHandler) CreateDeviceAction(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	ref := strings.TrimSpace(c.Param("ref"))
	if ref == "" || utf8.RuneCountInString(ref) > 256 {
		response.BadRequest(c, "device ref is required and must be at most 256 characters")
		return
	}
	var req riskRestrictionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	explicitType := strings.TrimSpace(req.SubjectType)
	if explicitType != "" && explicitType != risk.SubjectDevice {
		if req.ProductID != "" {
			pid, ok := keyProductFilter(c, req.ProductID)
			if !ok {
				return
			}
			req.ProductID = pid
		}
		h.createRestriction(c, req, risk.SubjectDevice, ref, "")
		return
	}
	requested := strings.TrimSpace(req.ProductID)
	if requested == "" {
		requested = strings.TrimSpace(c.Query("product_id"))
	}
	if requested != "" || h.apiKeyBoundProduct(c) != "" {
		productID, ok := keyProductFilter(c, requested)
		if !ok {
			return
		}
		req.ProductID = productID
	}
	h.createRestriction(c, req, risk.SubjectDevice, ref, req.ProductID)
}

func (h *AdminRiskHandler) restrictionScoped(c *gin.Context, id string) (*model.RiskRestriction, string, bool) {
	r, err := h.Store.FindRiskRestriction(c.Request.Context(), id)
	if errors.Is(err, store.ErrRiskRestrictionNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_RESTRICTION_NOT_FOUND", "risk restriction not found")
		return nil, "", false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, "", false
	}
	productID := ""
	switch r.SubjectType {
	case risk.SubjectLicense:
		pid, err := h.Store.GetLicenseProductID(c.Request.Context(), r.SubjectID)
		if err == nil {
			productID = pid
		}
	case risk.SubjectActivation:
		pid, err := h.Store.GetActivationProductID(c.Request.Context(), r.SubjectID)
		if err == nil {
			productID = pid
		}
	case risk.SubjectDevice:
		if prefix, _, found := strings.Cut(r.SubjectID, ":"); found {
			productID = prefix
		}
	}
	if !requireKeyProductScope(c, productID) {
		return nil, "", false
	}
	return r, productID, true
}

func (h *AdminRiskHandler) revokeRestriction(c *gin.Context, r *model.RiskRestriction, productID, reason string) {
	updated, err := h.Store.RevokeRiskRestriction(c.Request.Context(), r.ID, adminID(c), reason)
	if errors.Is(err, store.ErrRiskRestrictionNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_RESTRICTION_NOT_FOUND", "risk restriction not found")
		return
	}
	if errors.Is(err, store.ErrRiskRestrictionInactive) {
		response.Err(c, http.StatusConflict, "RISK_RESTRICTION_INACTIVE", "risk restriction is not active")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, productID, "risk_restriction", updated.ID, "risk_restriction_revoked", map[string]any{
		"subject_type": updated.SubjectType, "subject_id": updated.SubjectID,
		"action": updated.Action, "reason": reason,
	})
	h.dispatchRiskEvent(c, model.EventRiskRestrictionRevoked, productID, map[string]any{
		"restriction_id": updated.ID, "subject_type": updated.SubjectType,
		"action": updated.Action, "status": updated.Status, "revoked_at": updated.RevokedAt,
	})
	response.OK(c, updated)
}

func (h *AdminRiskHandler) readRevokeReason(c *gin.Context) (string, bool) {
	var req struct {
		Reason string `json:"reason"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid request body")
			return "", false
		}
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok || reason == "" {
		response.BadRequest(c, "reason is required and must be at most 500 characters")
		return "", false
	}
	return reason, true
}

func (h *AdminRiskHandler) RevokeRestriction(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	r, productID, ok := h.restrictionScoped(c, c.Param("id"))
	if !ok {
		return
	}
	reason, ok := h.readRevokeReason(c)
	if !ok {
		return
	}
	h.revokeRestriction(c, r, productID, reason)
}

func (h *AdminRiskHandler) CreateLicenseRestriction(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	var req riskRestrictionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.SubjectType = risk.SubjectLicense
	req.SubjectID = licenseID
	h.createRestriction(c, req, risk.SubjectLicense, licenseID, "")
}

func (h *AdminRiskHandler) RevokeLicenseRestriction(c *gin.Context) {
	if !h.requireRiskDisposition(c) {
		return
	}
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	r, err := h.Store.FindRiskRestriction(c.Request.Context(), c.Param("restriction_id"))
	if errors.Is(err, store.ErrRiskRestrictionNotFound) || errors.Is(err, sql.ErrNoRows) ||
		(err == nil && (r.SubjectType != risk.SubjectLicense || r.SubjectID != licenseID)) {
		response.Err(c, http.StatusNotFound, "RISK_RESTRICTION_NOT_FOUND", "risk restriction not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	reason, ok := h.readRevokeReason(c)
	if !ok {
		return
	}
	productID, _ := h.Store.GetLicenseProductID(c.Request.Context(), licenseID)
	h.revokeRestriction(c, r, productID, reason)
}

func (h *AdminRiskHandler) ListRestrictions(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status != "" && status != "all" && status != "active" && status != "expired" && status != "revoked" {
		response.BadRequest(c, "invalid restriction status")
		return
	}
	subjectType := strings.TrimSpace(c.Query("subject_type"))
	switch subjectType {
	case "", risk.SubjectLicense, risk.SubjectIP, risk.SubjectDevice, risk.SubjectActivation:
	default:
		response.BadRequest(c, "invalid restriction subject_type")
		return
	}
	page := listPage(c)
	items, total, err := h.Store.ListRiskRestrictions(c.Request.Context(), store.RiskRestrictionFilter{
		SubjectType: subjectType, SubjectID: strings.TrimSpace(c.Query("subject_id")),
		ProductID: productID, Status: status, Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "restrictions", items, total, page)
}

// ─── IP / device profiles ───

func (h *AdminRiskHandler) GetIPProfile(c *gin.Context) {
	ip, ok := ippolicy.Normalize(c.Param("ip"))
	if !ok {
		response.Err(c, http.StatusBadRequest, "INVALID_IP", "ip must be a valid IPv4 or IPv6 address")
		return
	}
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	var profile *model.RiskIPProfile
	var err error
	if productID == "" {
		profile, err = h.Store.GetRiskIPProfile(c.Request.Context(), ip)
	} else {
		profile, err = h.Store.GetRiskIPProfileForProduct(c.Request.Context(), ip, productID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_IP_NOT_FOUND", "no risk profile exists for this IP in the requested product")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	licenses, err := h.Store.ListRiskIPLicenses(c.Request.Context(), ip, productID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	events, _, err := h.Store.ListRiskEvents(c.Request.Context(), store.RiskEventFilter{
		IPAddress: ip, ProductID: productID, Limit: 100,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	restrictions, _, err := h.Store.ListRiskRestrictions(c.Request.Context(), store.RiskRestrictionFilter{
		SubjectType: risk.SubjectIP, SubjectID: ip, Status: "all", Limit: 200,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	signals, _, err := h.Store.ListRiskSignals(c.Request.Context(), store.RiskSignalFilter{
		ProductID: productID, IPAddress: ip, Limit: 100,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"profile": profile, "licenses": response.Array(licenses),
		"events": response.Array(events), "restrictions": response.Array(restrictions),
		"signals": response.Array(signals),
	})
}

func (h *AdminRiskHandler) GetDeviceProfile(c *gin.Context) {
	ref := strings.TrimSpace(c.Param("ref"))
	if ref == "" || utf8.RuneCountInString(ref) > 256 {
		response.BadRequest(c, "device ref is required and must be at most 256 characters")
		return
	}
	productID, ok := h.deviceProduct(c, c.Query("product_id"))
	if !ok {
		return
	}
	profile, err := h.Store.GetRiskDeviceProfile(c.Request.Context(), productID, ref)
	if err != nil {
		response.Internal(c, err)
		return
	}
	licenses, err := h.Store.ListRiskDeviceLicenses(c.Request.Context(), productID, ref)
	if err != nil {
		response.Internal(c, err)
		return
	}
	ips, err := h.Store.ListRiskDeviceIPs(c.Request.Context(), productID, ref)
	if err != nil {
		response.Internal(c, err)
		return
	}
	events, _, err := h.Store.ListRiskEvents(c.Request.Context(), store.RiskEventFilter{
		ProductID: productID, DeviceRef: ref, Limit: 100,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	restrictions, _, err := h.Store.ListRiskRestrictions(c.Request.Context(), store.RiskRestrictionFilter{
		SubjectType: risk.SubjectDevice, SubjectID: productID + ":" + ref,
		Status: "all", Limit: 200,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	signals, _, err := h.Store.ListRiskSignals(c.Request.Context(), store.RiskSignalFilter{
		ProductID: productID, DeviceRef: ref, Limit: 100,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"profile": profile, "licenses": response.Array(licenses),
		"ips": response.Array(ips), "events": response.Array(events),
		"restrictions": response.Array(restrictions), "signals": response.Array(signals),
	})
}

// ─── Custom signals ───

func forbiddenRiskContextKey(key string) bool {
	normalized := strings.ToLower(key)
	normalized = strings.NewReplacer("_", "", "-", "", ".", "").Replace(normalized)
	for _, bad := range []string{"licensekey", "token", "password", "passwd", "secret", "email", "authorization", "apikey"} {
		if strings.Contains(normalized, bad) {
			return true
		}
	}
	return false
}

func validateRiskContextValue(v any, depth int) bool {
	if depth > 4 {
		return false
	}
	switch x := v.(type) {
	case nil, bool, float64:
		return true
	case string:
		return utf8.RuneCountInString(x) <= 512 && !riskEmailPattern.MatchString(x)
	case []any:
		if len(x) > 50 {
			return false
		}
		for _, item := range x {
			if !validateRiskContextValue(item, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		if len(x) > 50 {
			return false
		}
		for key, item := range x {
			if key == "" || len(key) > 64 || forbiddenRiskContextKey(key) {
				return false
			}
			if !validateRiskContextValue(item, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (h *AdminRiskHandler) validateRiskSignalContext(ctx map[string]any) (int, bool) {
	if ctx == nil {
		ctx = map[string]any{}
	}
	if !validateRiskContextValue(ctx, 0) {
		return 0, false
	}
	body, err := json.Marshal(ctx)
	if err != nil {
		return 0, false
	}
	limit := maxRiskSignalContextBytes
	if h.Risk != nil && h.Risk.MaxContextBytes() > 0 {
		limit = h.Risk.MaxContextBytes()
	}
	return len(body), len(body) <= limit
}

func (h *AdminRiskHandler) CreateSignal(c *gin.Context) {
	idemKey := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	if idemKey == "" {
		response.Err(c, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key is required for custom risk signals")
		return
	}
	var req struct {
		SubjectType string         `json:"subject_type"`
		SubjectID   string         `json:"subject_id"`
		ProductID   string         `json:"product_id"`
		SignalType  string         `json:"signal_type"`
		Value       *float64       `json:"value"`
		Severity    string         `json:"severity"`
		ObservedAt  *time.Time     `json:"observed_at"`
		Context     map[string]any `json:"context"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.SubjectType = strings.TrimSpace(req.SubjectType)
	req.SubjectID = strings.TrimSpace(req.SubjectID)
	req.SignalType = strings.TrimSpace(req.SignalType)
	if req.SignalType == "" || len(req.SignalType) > 64 || !strings.HasPrefix(req.SignalType, "custom.") {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "signal_type must be a custom.* key")
		return
	}
	if _, found := risk.LookupRule(req.SignalType); !found {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "signal_type is not a valid custom rule key")
		return
	}
	if req.Value != nil && (math.IsNaN(*req.Value) || math.IsInf(*req.Value, 0) || math.Abs(*req.Value) > 1e9) {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "value must be a finite number within the allowed range")
		return
	}
	if req.Severity == "" {
		req.Severity = risk.SeverityMedium
	}
	if !risk.IsValidSeverity(req.Severity) {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "invalid severity")
		return
	}
	now := time.Now().UTC()
	observedAt := now
	if req.ObservedAt != nil && !req.ObservedAt.IsZero() {
		observedAt = req.ObservedAt.UTC()
		if observedAt.After(now.Add(5*time.Minute)) || observedAt.Before(now.Add(-maxRiskSignalAge)) {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "observed_at is outside the accepted time range")
			return
		}
	}
	contextBytes, ok := h.validateRiskSignalContext(req.Context)
	if !ok {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "context is too large or contains a prohibited field")
		return
	}
	if req.Context == nil {
		req.Context = map[string]any{}
	}

	signal := &model.RiskSignal{
		SignalType: req.SignalType, Category: "custom", Value: req.Value,
		Severity: req.Severity, Context: req.Context, OccurredAt: observedAt,
	}
	var checkReq service.RiskCheckRequest
	switch req.SubjectType {
	case risk.SubjectLicense:
		if req.SubjectID == "" {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "subject_id is required")
			return
		}
		lic, err := h.Store.FindLicenseByID(c.Request.Context(), req.SubjectID)
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		if err != nil {
			response.Internal(c, err)
			return
		}
		if !requireKeyProductScope(c, lic.ProductID) {
			return
		}
		if req.ProductID != "" && req.ProductID != lic.ProductID {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "product_id does not match the license")
			return
		}
		req.ProductID = lic.ProductID
		signal.LicenseID, signal.ProductID = lic.ID, lic.ProductID
		checkReq = service.RiskCheckRequest{
			LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
			LicenseCreated: lic.CreatedAt,
		}
	case risk.SubjectIP:
		ip, ok := ippolicy.Normalize(req.SubjectID)
		if !ok {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "subject_id must be a valid IPv4 or IPv6 address")
			return
		}
		productID, ok := keyProductFilter(c, req.ProductID)
		if !ok {
			return
		}
		signal.IPAddress, signal.ProductID = ip, productID
		checkReq = service.RiskCheckRequest{ProductID: productID, IPAddress: ip}
	case risk.SubjectDevice:
		prefix, ref, found := strings.Cut(req.SubjectID, ":")
		if found {
			if prefix == "" || ref == "" {
				response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "device subject_id must be product_id:device_ref")
				return
			}
			if req.ProductID != "" && req.ProductID != prefix {
				response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "product_id does not match the device subject")
				return
			}
			req.ProductID = prefix
		} else {
			ref = req.SubjectID
		}
		if ref == "" || utf8.RuneCountInString(ref) > 256 {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "subject_id is required")
			return
		}
		productID, ok := h.deviceProduct(c, req.ProductID)
		if !ok {
			return
		}
		signal.ProductID, signal.DeviceRef = productID, ref
		checkReq = service.RiskCheckRequest{ProductID: productID, DeviceRef: ref}
	default:
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SIGNAL", "subject_type must be license, ip, or device")
		return
	}
	digest := sha256.Sum256([]byte("risk-signal:" + idemKey))
	signal.DedupeKey = "idem:" + hex.EncodeToString(digest[:12])

	if err := h.Store.RecordRiskSignal(c.Request.Context(), signal); err != nil {
		response.Internal(c, err)
		return
	}
	if h.Risk != nil {
		checkReq.Operation = risk.OperationVerify
		if err := h.Risk.AssessSignal(c.Request.Context(), checkReq, signal.SignalType); err != nil {
			slog.Warn("custom risk signal persisted but policy assessment failed", "signal_id", signal.ID, "error", err)
		}
	}
	h.auditRisk(c, signal.ProductID, "risk_signal", signal.ID, "custom_risk_signal_recorded", map[string]any{
		"subject_type": req.SubjectType, "signal_type": signal.SignalType,
		"severity": signal.Severity, "context_bytes": contextBytes,
	})
	response.Created(c, signal)
}

// ─── Export ───

type riskEventExportRow struct {
	ID             string    `json:"id"`
	LicenseID      string    `json:"license_id"`
	ProductID      string    `json:"product_id"`
	IPAddress      string    `json:"ip_address,omitempty"`
	DeviceRef      string    `json:"device_ref,omitempty"`
	RuleKey        string    `json:"rule_key"`
	Category       string    `json:"category"`
	Severity       string    `json:"severity"`
	Status         string    `json:"status"`
	Decision       string    `json:"decision"`
	ScoreDelta     int       `json:"score_delta"`
	Occurrences    int       `json:"occurrences"`
	ReasonCode     string    `json:"reason_code"`
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	CreatedAt      time.Time `json:"created_at"`
	ResolutionNote string    `json:"resolution_note,omitempty"`
}

func (h *AdminRiskHandler) ExportRiskEvents(c *gin.Context) {
	if !riskRequestCanExport(c) {
		response.Err(c, http.StatusForbidden, "FORBIDDEN", "risk export permission required")
		return
	}
	format := strings.ToLower(c.DefaultQuery("format", "csv"))
	if format != "csv" && format != "json" {
		response.BadRequest(c, "format must be csv or json")
		return
	}
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if !validRiskEventStatus(status) {
		response.BadRequest(c, "invalid risk event status")
		return
	}
	severity := strings.TrimSpace(c.Query("severity"))
	if severity != "" && !risk.IsValidSeverity(severity) {
		response.BadRequest(c, "invalid risk severity")
		return
	}
	decision := strings.TrimSpace(c.Query("decision"))
	if !validRiskDecision(decision) {
		response.BadRequest(c, "invalid risk decision")
		return
	}
	ruleKey := strings.TrimSpace(c.Query("rule_key"))
	if ruleKey != "" {
		if _, found := risk.LookupRule(ruleKey); !found {
			response.BadRequest(c, "unknown rule_key")
			return
		}
	}
	from, ok := parseRiskQueryTime(c, "from")
	if !ok {
		return
	}
	to, ok := parseRiskQueryTime(c, "to")
	if !ok {
		return
	}
	if from != nil && to != nil && !from.Before(*to) {
		response.BadRequest(c, "from must be before to")
		return
	}
	events, total, err := h.Store.ListRiskEvents(c.Request.Context(), store.RiskEventFilter{
		Status: status, Severity: severity, Decision: decision, RuleKey: ruleKey,
		LicenseID: strings.TrimSpace(c.Query("license_id")), IPAddress: strings.TrimSpace(c.Query("ip")),
		ProductID: productID, DeviceRef: strings.TrimSpace(c.Query("device_ref")),
		From: from, To: to, Limit: maxRiskExportRows,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	if total > maxRiskExportRows {
		response.BadRequest(c, fmt.Sprintf("export would contain %d rows; narrow filters to at most %d", total, maxRiskExportRows))
		return
	}
	rows := make([]riskEventExportRow, 0, len(events))
	for _, ev := range events {
		rows = append(rows, riskEventExportRow{
			ID: ev.ID, LicenseID: ev.LicenseID, ProductID: ev.ProductID,
			IPAddress: ev.IPAddress, DeviceRef: ev.DeviceRef, RuleKey: ev.RuleKey,
			Category: ev.Category, Severity: ev.Severity, Status: ev.Status,
			Decision: ev.Decision, ScoreDelta: ev.ScoreDelta, Occurrences: ev.Occurrences,
			ReasonCode: ev.ReasonCode, FirstSeenAt: ev.FirstSeenAt, LastSeenAt: ev.LastSeenAt,
			CreatedAt: ev.CreatedAt, ResolutionNote: ev.ResolutionNote,
		})
	}
	h.auditRisk(c, productID, "risk_event", "export", "risk_events_exported", map[string]any{
		"format": format, "count": len(rows), "product_id": productID,
		"status": status, "severity": severity, "decision": decision,
	})
	dateStr := time.Now().UTC().Format("2006-01-02")
	c.Header("Cache-Control", "no-store")
	if format == "json" {
		c.Header("Content-Type", "application/json")
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=risk-events-%s.json", dateStr))
		enc := json.NewEncoder(c.Writer)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rows); err != nil {
			slog.Error("risk export json encode", "error", err)
		}
		return
	}
	c.Header("Content-Type", "text/csv")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=risk-events-%s.csv", dateStr))
	w := csv.NewWriter(c.Writer)
	defer w.Flush()
	_ = w.Write([]string{
		"id", "license_id", "product_id", "ip_address", "device_ref", "rule_key",
		"category", "severity", "status", "decision", "score_delta", "occurrences",
		"reason_code", "first_seen_at", "last_seen_at", "created_at", "resolution_note",
	})
	for _, row := range rows {
		_ = w.Write(csvSafeRow([]string{
			row.ID, row.LicenseID, row.ProductID, row.IPAddress, row.DeviceRef,
			row.RuleKey, row.Category, row.Severity, row.Status, row.Decision,
			fmt.Sprintf("%d", row.ScoreDelta), fmt.Sprintf("%d", row.Occurrences),
			row.ReasonCode, row.FirstSeenAt.Format(time.RFC3339), row.LastSeenAt.Format(time.RFC3339),
			row.CreatedAt.Format(time.RFC3339), row.ResolutionNote,
		}))
	}
}
