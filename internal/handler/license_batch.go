package handler

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	MaxLicenseBatchCount = 500
	batchEmailModeNone   = "none"
	batchEmailModeRandom = "random"
)

type createLicenseBatchRequest struct {
	ProductID           string `json:"product_id" binding:"required"`
	PlanID              string `json:"plan_id" binding:"required"`
	Count               int    `json:"count" binding:"required"`
	KeyMode             string `json:"key_mode"`
	KeyValue            string `json:"key_value"`
	KeyTemplate         string `json:"key_template"`
	EmailMode           string `json:"email_mode"`
	EmailDomain         string `json:"email_domain"`
	Notes               string `json:"notes"`
	ExternalCustomerID  string `json:"external_customer_id"`
	ExternalWorkspaceID string `json:"external_workspace_id"`
	ValidUntil          string `json:"valid_until"`
	Quantity            *int   `json:"quantity"`
	SendEmail           bool   `json:"send_email"`
}

type licenseBatchCreated struct {
	BatchID        string `json:"batch_id"`
	RequestedCount int    `json:"requested_count"`
	CreatedCount   int    `json:"created_count"`
	// MissingCount is non-zero on an idempotent replay after some licenses in
	// the batch were permanently deleted. Replay never recreates those keys.
	MissingCount int               `json:"missing_count"`
	Licenses     []*licenseWithKey `json:"licenses"`
}

// CreateLicenseBatch creates a whole batch with one transaction and one
// response. No email is sent and no plaintext key is written to audit or
// webhook data.
func (h *AdminHandler) CreateLicenseBatch(c *gin.Context) {
	const maxBody = 256 * 1024
	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, maxBody+1))
	if err != nil {
		response.BadRequest(c, "could not read request body")
		return
	}
	if len(rawBody) > maxBody {
		response.Err(c, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE",
			"request body exceeds the batch creation limit (256 KiB)")
		return
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(rawBody))

	idempotencyKey := c.GetHeader("Idempotency-Key")
	if idempotencyKey != "" && !store.ValidIdempotencyKey(idempotencyKey) {
		response.BadRequest(c, "Idempotency-Key must be 1–256 chars, no control characters")
		return
	}
	idempotencyKeyHash := ""
	requestHash := ""
	if idempotencyKey != "" {
		idempotencyKeyHash = licenseBatchHash(idempotencyKey)
		requestHash = licenseBatchHash(string(rawBody))
		existing, findErr := h.Store.FindLicenseBatchByIdempotencyHash(c, idempotencyKeyHash)
		switch {
		case findErr == nil:
			if existing.IdempotencyRequestHash != requestHash {
				response.ErrWithDetails(c, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_CONFLICT",
					"Idempotency-Key reused with a different request body", nil)
				return
			}
			existingLicenses, listErr := h.Store.FindLicensesByBatchID(c, existing.ID)
			if listErr != nil {
				response.Internal(c, listErr)
				return
			}
			c.Header("Idempotent-Replayed", "true")
			respondLicenseBatchCreated(c, h.Store, existing.ID, existing.Count, existingLicenses)
			return
		case !errors.Is(findErr, sql.ErrNoRows):
			response.Internal(c, findErr)
			return
		}
	}

	var req createLicenseBatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "product_id, plan_id, and count are required")
		return
	}
	if req.Count < 1 || req.Count > MaxLicenseBatchCount {
		response.BadRequest(c, fmt.Sprintf("count must be between 1 and %d", MaxLicenseBatchCount))
		return
	}
	if req.SendEmail {
		response.BadRequest(c, "batch license creation does not send email; send_email must be false")
		return
	}
	if !requireKeyProductScope(c, req.ProductID) {
		return
	}
	if len(req.ExternalCustomerID) > 256 {
		response.BadRequest(c, "external_customer_id must be ≤ 256 chars")
		return
	}
	if len(req.ExternalWorkspaceID) > 256 {
		response.BadRequest(c, "external_workspace_id must be ≤ 256 chars")
		return
	}

	emailMode := strings.ToLower(strings.TrimSpace(req.EmailMode))
	emailDomain := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(req.EmailDomain, "@")))
	// Older callers omit email_mode but still send email_domain; keep
	// those on random mode. A request with neither creates licenses with
	// no email, which is now a supported first-class state.
	if emailMode == "" {
		if emailDomain == "" {
			emailMode = batchEmailModeNone
		} else {
			emailMode = batchEmailModeRandom
		}
	}
	switch emailMode {
	case batchEmailModeNone:
		if emailDomain != "" {
			response.BadRequest(c, "email_domain is not allowed when email_mode is none")
			return
		}
	case batchEmailModeRandom:
		if emailDomain == "" {
			response.BadRequest(c, "email_domain is required in random email mode")
			return
		}
		if appErr := apperr.ValidateEmail("kg-batch@" + emailDomain); appErr != nil {
			response.BadRequest(c, "email_domain must be a valid email domain")
			return
		}
	default:
		response.BadRequest(c, "email_mode must be none or random")
		return
	}

	keyMode := strings.ToLower(strings.TrimSpace(req.KeyMode))
	if keyMode == "" {
		keyMode = licenseKeyModeRandom
	}
	switch keyMode {
	case licenseKeyModeRandom, licenseKeyModeTemplate:
	case licenseKeyModeExact:
		if req.Count != 1 {
			response.BadRequest(c, "an exact license key can only be created one at a time")
			return
		}
	default:
		response.BadRequest(c, "key_mode must be random, exact, or template")
		return
	}

	var validUntil *time.Time
	if req.ValidUntil != "" {
		ts, err := time.Parse(time.RFC3339, req.ValidUntil)
		if err != nil {
			response.BadRequest(c, "valid_until must be an RFC 3339 timestamp")
			return
		}
		if !ts.After(time.Now()) {
			response.BadRequest(c, "valid_until must be in the future")
			return
		}
		validUntil = &ts
	}

	plan, err := h.Store.FindPlanByID(c, req.PlanID)
	if err != nil {
		response.NotFound(c, "plan not found")
		return
	}
	if plan.ProductID != req.ProductID {
		response.Err(c, http.StatusBadRequest, "PLAN_PRODUCT_MISMATCH",
			"plan does not belong to the requested product")
		return
	}
	product, err := h.Store.FindProductByID(c, req.ProductID)
	if err != nil {
		response.NotFound(c, "product not found")
		return
	}

	status := model.StatusActive
	if plan.LicenseType == "trial" {
		status = model.StatusTrialing
	}
	quantity := 1
	if plan.PerSeat {
		if req.Quantity != nil {
			if *req.Quantity < plan.MinQuantity || *req.Quantity > plan.MaxQuantity {
				response.Conflict(c, "QUANTITY_OUT_OF_RANGE",
					fmt.Sprintf("this license's plan sells %d to %d seats", plan.MinQuantity, plan.MaxQuantity),
					gin.H{"min": plan.MinQuantity, "max": plan.MaxQuantity})
				return
			}
			quantity = *req.Quantity
		} else {
			quantity = max(1, plan.MinQuantity)
		}
	} else if req.Quantity != nil && *req.Quantity > 1 {
		response.Conflict(c, "NOT_PER_SEAT", "this license's plan is not sold per seat", nil)
		return
	}

	now := time.Now()
	effectiveValidUntil := validUntil
	if effectiveValidUntil == nil && plan.LicenseType == "trial" && plan.TrialDays > 0 {
		until := now.Add(time.Duration(plan.TrialDays) * 24 * time.Hour)
		effectiveValidUntil = &until
	}
	var updatesUntil *time.Time
	if updates := plan.InitialUpdatesUntil(now); updates != nil {
		if h.maintenanceGated(c) {
			return
		}
		if h.feedNotGated(c, product) {
			return
		}
		updatesUntil = updates
	}

	batchID := uuid.NewString()
	licenses := make([]*model.License, 0, req.Count)
	seen := make(map[string]int, req.Count)
	for sequence := 1; sequence <= req.Count; sequence++ {
		var key string
		switch keyMode {
		case licenseKeyModeRandom:
			key = license.GenerateKey(product.LicensePrefix)
		default:
			key, err = resolveLicenseCreateKey(c, h.Store, req.ProductID,
				keyMode, req.KeyValue, req.KeyTemplate, batchID, sequence, req.Count)
			if err != nil {
				if isLicenseKeyInputError(err) {
					response.BadRequest(c, err.Error())
				} else {
					response.Internal(c, err)
				}
				return
			}
		}
		if previous, exists := seen[key]; exists {
			response.Conflict(c, "DUPLICATE_KEY_IN_BATCH",
				fmt.Sprintf("template produced the same key at positions %d and %d; add {random}, {seq}, or a batch-specific segment", previous, sequence),
				nil)
			return
		}
		seen[key] = sequence

		email := ""
		if emailMode == batchEmailModeRandom {
			email = randomBatchEmail(emailDomain)
		}
		licenses = append(licenses, &model.License{
			ProductID:           req.ProductID,
			PlanID:              req.PlanID,
			Email:               email,
			LicenseKey:          key,
			Status:              status,
			Notes:               req.Notes,
			ExternalCustomerID:  req.ExternalCustomerID,
			ExternalWorkspaceID: req.ExternalWorkspaceID,
			Quantity:            quantity,
			ValidUntil:          effectiveValidUntil,
			UpdatesUntil:        updatesUntil,
			UpdatesTermsSet:     true,
			BatchID:             batchID,
		})
	}

	batch := &model.LicenseBatch{
		ID: batchID, ProductID: req.ProductID, PlanID: req.PlanID,
		ActorType: "admin", ActorID: adminID(c), KeyMode: keyMode,
		Count: req.Count, Notes: req.Notes,
		IdempotencyKeyHash: idempotencyKeyHash, IdempotencyRequestHash: requestHash,
	}
	if err := h.Store.CreateLicenseBatch(c, batch, licenses, plan); err != nil {
		if errors.Is(err, store.ErrUpdatePeriodNotEnforceable) {
			response.Conflict(c, "FEED_NOT_GATED",
				"the product's update feeds no longer require the license key, so licenses with an update period cannot be issued for it",
				gin.H{"product_id": req.ProductID})
			return
		}
		if errors.Is(err, store.ErrPlanChanged) {
			response.Conflict(c, "PLAN_CHANGED",
				"the plan's license type changed while this batch was being created; reload and try again", nil)
			return
		}
		if errors.Is(err, store.ErrActivationTermConflict) {
			response.BadRequest(c, "valid_until must be empty on a plan whose term starts at first activation")
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			response.NotFound(c, "plan not found")
			return
		}
		if store.IsUniqueViolation(err) {
			if idempotencyKeyHash != "" {
				existing, findErr := h.Store.FindLicenseBatchByIdempotencyHash(c, idempotencyKeyHash)
				if findErr == nil {
					if existing.IdempotencyRequestHash != requestHash {
						response.ErrWithDetails(c, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_CONFLICT",
							"Idempotency-Key reused with a different request body", nil)
						return
					}
					existingLicenses, listErr := h.Store.FindLicensesByBatchID(c, existing.ID)
					if listErr != nil {
						response.Internal(c, listErr)
						return
					}
					c.Header("Idempotent-Replayed", "true")
					respondLicenseBatchCreated(c, h.Store, existing.ID, existing.Count, existingLicenses)
					return
				}
				if !errors.Is(findErr, sql.ErrNoRows) {
					response.Internal(c, findErr)
					return
				}
			}
			response.Conflict(c, "LICENSE_KEY_CONFLICT", "one of the batch license keys already exists", nil)
			return
		}
		response.Internal(c, err)
		return
	}

	ids := make([]string, 0, len(licenses))
	for _, l := range licenses {
		ids = append(ids, l.ID)
	}
	h.Store.Audit(c, &model.AuditLog{
		Entity: "license_batch", EntityID: batch.ID, Action: "created",
		ActorType: "admin", ActorID: adminID(c), ProductID: req.ProductID,
		Changes: map[string]any{
			"count": req.Count, "key_mode": keyMode, "plan_id": req.PlanID,
		},
	})
	if h.Webhook != nil {
		h.Webhook.Dispatch(c, req.ProductID, "license.batch_created", map[string]any{
			"batch_id": batch.ID, "plan_id": req.PlanID,
			"count": req.Count, "license_ids": ids,
		})
	}

	respondLicenseBatchCreated(c, h.Store, batch.ID, req.Count, licenses)
}

func randomBatchEmail(domain string) string {
	local := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	return "kg-" + local + "@" + domain
}

func respondLicenseBatchCreated(c *gin.Context, s *store.Store, batchID string, requestedCount int, licenses []*model.License) {
	items := make([]*licenseWithKey, 0, len(licenses))
	for _, l := range licenses {
		items = append(items, &licenseWithKey{License: l, LicenseKey: s.DecryptLicenseKey(l)})
	}
	missingCount := requestedCount - len(licenses)
	if missingCount < 0 {
		missingCount = 0
	}
	c.Header("Cache-Control", "no-store")
	response.Created(c, licenseBatchCreated{
		BatchID: batchID, RequestedCount: requestedCount,
		CreatedCount: len(licenses), MissingCount: missingCount, Licenses: items,
	})
}

func licenseBatchHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
