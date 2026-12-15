package handler

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	defaultLicenseCleanupPreviewLimit = 50
	maxLicenseCleanupPreviewLimit     = 200
	maxLicenseCleanupReasonRunes      = 500
)

type licenseCleanupRequest struct {
	ProductID       string   `json:"product_id"`
	PlanID          string   `json:"plan_id"`
	BatchID         string   `json:"batch_id"`
	Notes           string   `json:"notes"`
	CreatedFrom     string   `json:"created_from"`
	CreatedTo       string   `json:"created_to"`
	InvalidatedFrom string   `json:"invalidated_from"`
	InvalidatedTo   string   `json:"invalidated_to"`
	Types           []string `json:"types"`
	ActivationState string   `json:"activation_state"`
	MinDeviceSeats  *int     `json:"min_device_seats"`
	MaxDeviceSeats  *int     `json:"max_device_seats"`
	Limit           int      `json:"limit"`
	Offset          int      `json:"offset"`
}

type licenseCleanupCandidateResponse struct {
	ID                 string                     `json:"id"`
	ProductID          string                     `json:"product_id"`
	ProductName        string                     `json:"product_name"`
	PlanID             string                     `json:"plan_id"`
	PlanName           string                     `json:"plan_name"`
	BatchID            string                     `json:"batch_id,omitempty"`
	Email              string                     `json:"email"`
	Status             string                     `json:"status"`
	CleanupType        model.LicenseCleanupType   `json:"cleanup_type"`
	ValidUntil         *time.Time                 `json:"valid_until,omitempty"`
	InvalidatedAt      *time.Time                 `json:"invalidated_at,omitempty"`
	CreatedAt          time.Time                  `json:"created_at"`
	Notes              string                     `json:"notes,omitempty"`
	ActivationCount    int                        `json:"activation_count"`
	DeviceSeatCount    int                        `json:"device_seat_count"`
	ActiveSessionCount int                        `json:"active_session_count"`
	Deletable          bool                       `json:"deletable"`
	Reason             model.LicenseCleanupReason `json:"reason,omitempty"`
	LicenseKeyPrefix   string                     `json:"license_key_prefix,omitempty"`
	LicenseKeyHint     string                     `json:"license_key_hint,omitempty"`
	LicenseKeyMasked   string                     `json:"license_key_masked"`
}

type licenseCleanupPreviewResponse struct {
	Items               []licenseCleanupCandidateResponse `json:"items"`
	Total               int                               `json:"total"`
	Eligible            int                               `json:"eligible"`
	Protected           int                               `json:"protected"`
	ReleasedDeviceSeats int                               `json:"released_device_seats"`
	ByStatus            map[string]int                    `json:"by_status"`
	ByType              map[string]int                    `json:"by_type"`
	ByReason            map[string]int                    `json:"by_reason"`
	SelectionToken      string                            `json:"selection_token"`
	Limit               int                               `json:"limit"`
	Offset              int                               `json:"offset"`
}

type licenseDeletionResponse struct {
	LicenseID           string     `json:"license_id"`
	ProductID           string     `json:"product_id"`
	PlanID              string     `json:"plan_id"`
	BatchID             string     `json:"batch_id,omitempty"`
	Email               string     `json:"email"`
	StatusBefore        string     `json:"status_before"`
	ValidUntil          *time.Time `json:"valid_until,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	ActivationCount     int        `json:"activation_count"`
	ReleasedDeviceSeats int        `json:"released_device_seats"`
	LicenseKeyPrefix    string     `json:"license_key_prefix,omitempty"`
	LicenseKeyHint      string     `json:"license_key_hint,omitempty"`
	LicenseKeyMasked    string     `json:"license_key_masked"`
	DeletedAt           time.Time  `json:"deleted_at"`
}

// DeleteLicense permanently deletes one server-assessed ended license and
// releases its key for future reuse.
//
// DELETE /api/v1/admin/licenses/:id
func (h *AdminHandler) DeleteLicense(c *gin.Context) {
	id := c.Param("id")
	if !h.checkLicenseScope(c, id) {
		return
	}

	var req struct {
		Reason     string `json:"reason"`
		ConfirmKey string `json:"confirm_key"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			response.BadRequest(c, "invalid JSON request body")
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > maxLicenseCleanupReasonRunes {
		response.BadRequest(c, "reason must be at most 500 characters")
		return
	}

	result, err := h.Store.DeleteLicense(c, id, store.LicenseDeletionMeta{
		ActorType: "admin",
		ActorID:   adminID(c),
		IPAddress: c.ClientIP(),
		Reason:    reason,
	})
	if err != nil {
		writeLicenseCleanupError(c, err)
		return
	}

	response.OK(c, licenseDeletionResponse{
		LicenseID:           result.LicenseID,
		ProductID:           result.ProductID,
		PlanID:              result.PlanID,
		BatchID:             result.BatchID,
		Email:               result.Email,
		StatusBefore:        result.Status,
		ValidUntil:          result.ValidUntil,
		CreatedAt:           result.CreatedAt,
		ActivationCount:     result.ActivationCount,
		ReleasedDeviceSeats: result.ReleasedDeviceSeats,
		LicenseKeyPrefix:    result.LicenseKeyPrefix,
		LicenseKeyHint:      result.LicenseKeyHint,
		LicenseKeyMasked:    result.LicenseKeyMasked,
		DeletedAt:           result.DeletedAt,
	})
}

// PreviewLicenseCleanup returns a read-only, server-computed view of the
// licenses matching a cleanup filter.
//
// POST /api/v1/admin/licenses/cleanup/preview
func (h *AdminHandler) PreviewLicenseCleanup(c *gin.Context) {
	var req licenseCleanupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid JSON request body")
		return
	}

	productID, ok := keyProductFilter(c, strings.TrimSpace(req.ProductID))
	if !ok {
		return
	}
	if productID == "" {
		response.BadRequest(c, "product_id is required for license cleanup")
		return
	}

	filter, problem := parseLicenseCleanupFilter(req, productID)
	if problem != "" {
		response.BadRequest(c, problem)
		return
	}
	preview, err := h.Store.PreviewLicenseCleanup(c, filter)
	if err != nil {
		if errors.Is(err, store.ErrLicenseCleanupProductRequired) {
			response.BadRequest(c, err.Error())
			return
		}
		response.Internal(c, err)
		return
	}

	items := make([]licenseCleanupCandidateResponse, 0, len(preview.Items))
	for _, item := range preview.Items {
		items = append(items, licenseCleanupCandidateResponse{
			ID:                 item.ID,
			ProductID:          item.ProductID,
			ProductName:        item.ProductName,
			PlanID:             item.PlanID,
			PlanName:           item.PlanName,
			BatchID:            item.BatchID,
			Email:              item.Email,
			Status:             item.Status,
			CleanupType:        item.CleanupType,
			ValidUntil:         item.ValidUntil,
			InvalidatedAt:      item.InvalidatedAt,
			CreatedAt:          item.CreatedAt,
			Notes:              item.Notes,
			ActivationCount:    item.ActivationCount,
			DeviceSeatCount:    item.DeviceSeatCount,
			ActiveSessionCount: item.ActiveSessionCount,
			Deletable:          item.Deletable,
			Reason:             item.Reason,
			LicenseKeyPrefix:   item.LicenseKeyPrefix,
			LicenseKeyHint:     item.LicenseKeyHint,
			LicenseKeyMasked:   item.LicenseKeyMasked,
		})
	}

	byType := make(map[string]int, len(preview.ByType))
	for typ, count := range preview.ByType {
		byType[string(typ)] = count
	}
	byReason := make(map[string]int, len(preview.ByReason))
	for reason, count := range preview.ByReason {
		byReason[string(reason)] = count
	}
	byStatus := make(map[string]int, len(preview.ByStatus))
	for status, count := range preview.ByStatus {
		byStatus[status] = count
	}

	response.OK(c, licenseCleanupPreviewResponse{
		Items:               items,
		Total:               preview.Total,
		Eligible:            preview.Eligible,
		Protected:           preview.Protected,
		ReleasedDeviceSeats: preview.ReleasedDeviceSeats,
		ByStatus:            byStatus,
		ByType:              byType,
		ByReason:            byReason,
		SelectionToken:      preview.SelectionToken,
		Limit:               preview.Limit,
		Offset:              preview.Offset,
	})
}

func parseLicenseCleanupFilter(req licenseCleanupRequest, productID string) (store.LicenseCleanupFilter, string) {
	filter := store.LicenseCleanupFilter{
		ProductID:       productID,
		PlanID:          strings.TrimSpace(req.PlanID),
		BatchID:         strings.TrimSpace(req.BatchID),
		Notes:           strings.TrimSpace(req.Notes),
		ActivationState: strings.TrimSpace(req.ActivationState),
		MinDeviceSeats:  req.MinDeviceSeats,
		MaxDeviceSeats:  req.MaxDeviceSeats,
		Offset:          req.Offset,
		Limit:           req.Limit,
	}

	var problem string
	if filter.CreatedFrom, problem = parseCleanupTime("created_from", req.CreatedFrom); problem != "" {
		return filter, problem
	}
	if filter.CreatedTo, problem = parseCleanupTime("created_to", req.CreatedTo); problem != "" {
		return filter, problem
	}
	if filter.InvalidatedFrom, problem = parseCleanupTime("invalidated_from", req.InvalidatedFrom); problem != "" {
		return filter, problem
	}
	if filter.InvalidatedTo, problem = parseCleanupTime("invalidated_to", req.InvalidatedTo); problem != "" {
		return filter, problem
	}
	if filter.CreatedFrom != nil && filter.CreatedTo != nil && filter.CreatedFrom.After(*filter.CreatedTo) {
		return filter, "created_from must not be after created_to"
	}
	if filter.InvalidatedFrom != nil && filter.InvalidatedTo != nil && filter.InvalidatedFrom.After(*filter.InvalidatedTo) {
		return filter, "invalidated_from must not be after invalidated_to"
	}

	switch filter.ActivationState {
	case "", "activated", "unactivated":
	default:
		return filter, "activation_state must be activated or unactivated"
	}
	if req.MinDeviceSeats != nil && *req.MinDeviceSeats < 0 {
		return filter, "min_device_seats must be zero or greater"
	}
	if req.MaxDeviceSeats != nil && *req.MaxDeviceSeats < 0 {
		return filter, "max_device_seats must be zero or greater"
	}
	if req.MinDeviceSeats != nil && req.MaxDeviceSeats != nil && *req.MinDeviceSeats > *req.MaxDeviceSeats {
		return filter, "min_device_seats must not exceed max_device_seats"
	}

	seenTypes := make(map[model.LicenseCleanupType]bool, len(req.Types))
	for _, raw := range req.Types {
		typ := model.LicenseCleanupType(strings.TrimSpace(raw))
		switch typ {
		case model.LicenseCleanupTypeRevoked,
			model.LicenseCleanupTypeExpired,
			model.LicenseCleanupTypeCanceled,
			model.LicenseCleanupTypeStaleExpired:
			if !seenTypes[typ] {
				seenTypes[typ] = true
				filter.Types = append(filter.Types, typ)
			}
		default:
			return filter, "types contains an unsupported cleanup type"
		}
	}

	if filter.Offset < 0 {
		return filter, "offset must be zero or greater"
	}
	if filter.Limit < 0 {
		return filter, "limit must be zero or greater"
	}
	if filter.Limit == 0 {
		filter.Limit = defaultLicenseCleanupPreviewLimit
	}
	if filter.Limit > maxLicenseCleanupPreviewLimit {
		return filter, "limit must be at most 200"
	}
	return filter, ""
}

func parseCleanupTime(field, raw string) (*time.Time, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return nil, field + " must be an RFC3339 timestamp"
	}
	parsed = parsed.UTC()
	return &parsed, ""
}

func writeLicenseCleanupError(c *gin.Context, err error) {
	if errors.Is(err, store.ErrLicenseNotFound) {
		response.NotFound(c, "license not found")
		return
	}
	var notDeletable *store.LicenseNotDeletableError
	if errors.As(err, &notDeletable) {
		switch notDeletable.Reason {
		case model.LicenseCleanupReasonStillActive:
			response.Conflict(c, "LICENSE_STILL_ACTIVE", "license is still active", gin.H{"reason": notDeletable.Reason})
		case model.LicenseCleanupReasonSuspended:
			// Keep the existing 403 status for LICENSE_SUSPENDED: response
			// codes have one status across the entire API contract.
			response.ErrWithDetails(c, http.StatusForbidden, "LICENSE_SUSPENDED",
				"suspended license cannot be deleted", gin.H{"reason": notDeletable.Reason})
		case model.LicenseCleanupReasonPaymentRecord:
			response.Conflict(c, "LICENSE_HAS_PAYMENT_RECORD", "license has a payment record", gin.H{"reason": notDeletable.Reason})
		case model.LicenseCleanupReasonSubscriptionRecord:
			response.Conflict(c, "LICENSE_HAS_SUBSCRIPTION_RECORD", "license has a subscription record", gin.H{"reason": notDeletable.Reason})
		default:
			response.Conflict(c, "LICENSE_NOT_DELETABLE", "license is not deletable", gin.H{"reason": notDeletable.Reason})
		}
		return
	}
	response.Internal(c, err)
}
