package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
)

// ErrLicenseCleanupProductRequired keeps cleanup scoped to one product. The
// preview and bulk endpoints are deliberately not cross-product operations:
// a caller must say which product's ended licenses are being reviewed.
var ErrLicenseCleanupProductRequired = errors.New("product_id is required for license cleanup")

// LicenseNotDeletableError is returned when the server's cleanup assessment
// refuses a permanent deletion. Reason is safe to expose to the admin UI.
type LicenseNotDeletableError struct {
	Reason model.LicenseCleanupReason
}

func (e *LicenseNotDeletableError) Error() string {
	switch e.Reason {
	case model.LicenseCleanupReasonStillActive:
		return "license is still active"
	case model.LicenseCleanupReasonSuspended:
		return "suspended license cannot be deleted"
	case model.LicenseCleanupReasonPaymentRecord:
		return "license has a payment record"
	case model.LicenseCleanupReasonSubscriptionRecord:
		return "license has a subscription record"
	default:
		return "license is not deletable"
	}
}

// LicenseCleanupFilter narrows a cleanup preview or bulk cleanup to the
// licenses one administrator is actually looking at.
type LicenseCleanupFilter struct {
	ProductID string
	PlanID    string
	BatchID   string
	Notes     string

	CreatedFrom *time.Time
	CreatedTo   *time.Time

	// InvalidatedFrom/To compare against the effective end time: updated_at
	// for a revoked license (when it was revoked), otherwise valid_until,
	// falling back to canceled_at/updated_at for rows without an expiry.
	InvalidatedFrom *time.Time
	InvalidatedTo   *time.Time

	Types           []model.LicenseCleanupType
	ActivationState string // "", "activated", "unactivated"
	MinDeviceSeats  *int
	MaxDeviceSeats  *int
	Offset          int
	Limit           int
}

// LicenseCleanupCandidate is one safe, admin-facing preview row. It never
// carries a plaintext license key or a stored device fingerprint.
type LicenseCleanupCandidate struct {
	ID                 string
	ProductID          string
	ProductName        string
	PlanID             string
	PlanName           string
	BatchID            string
	Email              string
	Status             string
	CleanupType        model.LicenseCleanupType
	ValidUntil         *time.Time
	InvalidatedAt      *time.Time
	CreatedAt          time.Time
	Notes              string
	ActivationCount    int
	DeviceSeatCount    int
	ActiveSessionCount int
	Deletable          bool
	Reason             model.LicenseCleanupReason
	LicenseKeyPrefix   string
	LicenseKeyHint     string
	LicenseKeyMasked   string
}

// LicenseCleanupPreview is the complete server-computed answer to a preview
// request. Items is the requested page; the counters and selection token cover
// every row matching the filter, not only that page.
type LicenseCleanupPreview struct {
	Total               int
	Eligible            int
	Protected           int
	ReleasedDeviceSeats int
	ByStatus            map[string]int
	ByType              map[model.LicenseCleanupType]int
	ByReason            map[model.LicenseCleanupReason]int
	Items               []*LicenseCleanupCandidate
	SelectionToken      string
	Limit               int
	Offset              int
}

// LicenseDeletionMeta is the operator context captured in the deletion audit.
type LicenseDeletionMeta struct {
	ActorType        string
	ActorID          string
	IPAddress        string
	Reason           string
	BatchOperationID string
}

// LicenseCleanupSelectionMode says whether a bulk cleanup acts on an explicit
// subset of the previewed results or on every eligible row in the filter.
type LicenseCleanupSelectionMode string

const (
	LicenseCleanupSelectionSelected LicenseCleanupSelectionMode = "selected"
	LicenseCleanupSelectionAll      LicenseCleanupSelectionMode = "all"
)

const (
	LicenseCleanupSkipNotFound   = "not_found"
	LicenseCleanupSkipOutOfScope = "out_of_scope"
)

// LicenseCleanupBulkInput is the server-validated request for a bulk cleanup.
// The filter is authoritative: the selected IDs only narrow that previewed
// set and can never add rows outside it.
type LicenseCleanupBulkInput struct {
	Filter         LicenseCleanupFilter
	SelectionMode  LicenseCleanupSelectionMode
	LicenseIDs     []string
	SelectionToken string
	ConfirmCount   int
	Meta           LicenseDeletionMeta
}

// LicenseCleanupSkippedItem explains why one selected license was not deleted.
// Reasons use the shared LicenseCleanupReason values where applicable.
type LicenseCleanupSkippedItem struct {
	LicenseID string `json:"license_id"`
	Reason    string `json:"reason"`
}

// LicenseCleanupBulkResult is the safe response after a bulk cleanup.
type LicenseCleanupBulkResult struct {
	BatchOperationID    string
	RequestedCount      int
	DeletedCount        int
	SkippedCount        int
	ReleasedDeviceSeats int
	DeletedLicenseIDs   []string
	SkippedItems        []LicenseCleanupSkippedItem
	CompletedAt         time.Time
}

// LicenseCleanupScopeChangedError means the preview the caller confirmed no
// longer matches the server's eligible set. The request must not delete a
// partial or widened set; the caller has to refresh the preview.
type LicenseCleanupScopeChangedError struct {
	Reason string
}

func (e *LicenseCleanupScopeChangedError) Error() string {
	if e.Reason == "" {
		return "license cleanup preview is stale; refresh and try again"
	}
	return "license cleanup preview is stale: " + e.Reason
}

// LicenseCleanupSelectionError means the selection mode, chosen IDs, or
// confirmation count is invalid for the previewed filter.
type LicenseCleanupSelectionError struct {
	Problem string
}

func (e *LicenseCleanupSelectionError) Error() string {
	return e.Problem
}

// LicenseCleanupLimitError means one request would exceed the safe bulk cap.
type LicenseCleanupLimitError struct {
	Count int
	Limit int
}

func (e *LicenseCleanupLimitError) Error() string {
	return fmt.Sprintf("license cleanup may delete at most %d licenses per request (requested %d)", e.Limit, e.Count)
}

// LicenseDeletionResult is the safe response after a permanent deletion.
type LicenseDeletionResult struct {
	LicenseID           string
	ProductID           string
	PlanID              string
	BatchID             string
	Email               string
	Status              string
	ValidUntil          *time.Time
	CreatedAt           time.Time
	ActivationCount     int
	ReleasedDeviceSeats int
	LicenseKeyPrefix    string
	LicenseKeyHint      string
	LicenseKeyMasked    string
	DeletedAt           time.Time
}

type licenseCleanupRow struct {
	ID                      string     `bun:"id"`
	ProductID               string     `bun:"product_id"`
	ProductName             string     `bun:"product_name"`
	PlanID                  string     `bun:"plan_id"`
	PlanName                string     `bun:"plan_name"`
	PlanGraceDays           int        `bun:"plan_grace_days"`
	PlanTrialFallbackPlanID string     `bun:"plan_trial_fallback_plan_id"`
	BatchID                 string     `bun:"batch_id"`
	Email                   string     `bun:"email"`
	Status                  string     `bun:"status"`
	ValidUntil              *time.Time `bun:"valid_until"`
	CanceledAt              *time.Time `bun:"canceled_at"`
	CreatedAt               time.Time  `bun:"created_at"`
	UpdatedAt               time.Time  `bun:"updated_at"`
	Notes                   string     `bun:"notes"`
	ActivationTermMinutes   int        `bun:"activation_term_minutes"`
	ActivationTermDays      int        `bun:"activation_term_days"`
	ActivationTermScope     string     `bun:"activation_term_scope"`
	PaymentProvider         string     `bun:"payment_provider"`
	StripeCustomerID        string     `bun:"stripe_customer_id"`
	StripeSubscriptionID    string     `bun:"stripe_subscription_id"`
	PayPalSubscriptionID    string     `bun:"paypal_subscription_id"`
	StripePaymentIntentID   string     `bun:"stripe_payment_intent_id"`
	StripeCheckoutSessionID string     `bun:"stripe_checkout_session_id"`
	SignupSource            string     `bun:"signup_source"`
	LicenseKey              string     `bun:"license_key"`
	LicenseKeyEncrypted     []byte     `bun:"license_key_encrypted"`
	ActivationCount         int        `bun:"activation_count"`
	DeviceSeatCount         int        `bun:"device_seat_count"`
	ActiveSessionCount      int        `bun:"active_session_count"`
	HasSubscription         bool       `bun:"has_subscription"`
}

func (r *licenseCleanupRow) license() *model.License {
	return &model.License{
		ID:                      r.ID,
		ProductID:               r.ProductID,
		PlanID:                  r.PlanID,
		BatchID:                 r.BatchID,
		Email:                   r.Email,
		Status:                  r.Status,
		ValidUntil:              r.ValidUntil,
		CanceledAt:              r.CanceledAt,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
		Notes:                   r.Notes,
		ActivationTermMinutes:   r.ActivationTermMinutes,
		ActivationTermDays:      r.ActivationTermDays,
		ActivationTermScope:     r.ActivationTermScope,
		PaymentProvider:         r.PaymentProvider,
		StripeCustomerID:        r.StripeCustomerID,
		StripeSubscriptionID:    r.StripeSubscriptionID,
		PayPalSubscriptionID:    r.PayPalSubscriptionID,
		StripePaymentIntentID:   r.StripePaymentIntentID,
		StripeCheckoutSessionID: r.StripeCheckoutSessionID,
		SignupSource:            r.SignupSource,
		Plan: &model.Plan{
			ID:                  r.PlanID,
			Name:                r.PlanName,
			GraceDays:           r.PlanGraceDays,
			TrialFallbackPlanID: r.PlanTrialFallbackPlanID,
		},
	}
}

func normalizeLicenseCleanupTypes(in []model.LicenseCleanupType) []model.LicenseCleanupType {
	if len(in) == 0 {
		return []model.LicenseCleanupType{
			model.LicenseCleanupTypeRevoked,
			model.LicenseCleanupTypeExpired,
		}
	}
	seen := make(map[model.LicenseCleanupType]bool, len(in))
	out := make([]model.LicenseCleanupType, 0, len(in))
	for _, typ := range in {
		switch typ {
		case model.LicenseCleanupTypeRevoked,
			model.LicenseCleanupTypeExpired,
			model.LicenseCleanupTypeCanceled,
			model.LicenseCleanupTypeStaleExpired:
			if !seen[typ] {
				seen[typ] = true
				out = append(out, typ)
			}
		}
	}
	return out
}

func containsLicenseCleanupType(types []model.LicenseCleanupType, want model.LicenseCleanupType) bool {
	for _, typ := range types {
		if typ == want {
			return true
		}
	}
	return false
}

// cleanupTypeWhere is a deliberately broad SQL pre-filter. Exact
// classification still happens through model.LicenseCleanupTypeFor so SQL
// cannot drift from the shared grace-period rules.
func cleanupTypeWhere(types []model.LicenseCleanupType, now time.Time) (string, []any) {
	parts := make([]string, 0, len(types))
	args := make([]any, 0, 8)
	for _, typ := range types {
		switch typ {
		case model.LicenseCleanupTypeRevoked:
			parts = append(parts, "l.status = ?")
			args = append(args, model.StatusRevoked)
		case model.LicenseCleanupTypeExpired:
			parts = append(parts, "l.status = ?")
			args = append(args, model.StatusExpired)
		case model.LicenseCleanupTypeCanceled:
			parts = append(parts, "(l.status = ? AND (l.valid_until IS NULL OR l.valid_until <= ?))")
			args = append(args, model.StatusCanceled, now)
		case model.LicenseCleanupTypeStaleExpired:
			parts = append(parts, "(l.status IN (?, ?, ?) AND l.valid_until IS NOT NULL AND l.valid_until < ?)")
			args = append(args, model.StatusActive, model.StatusTrialing, model.StatusPastDue, now)
		}
	}
	if len(parts) == 0 {
		return "FALSE", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

func cleanupEffectiveEndAt(r *licenseCleanupRow) *time.Time {
	if r.Status == model.StatusRevoked && !r.UpdatedAt.IsZero() {
		t := r.UpdatedAt
		return &t
	}
	if r.ValidUntil != nil {
		return r.ValidUntil
	}
	if r.CanceledAt != nil {
		return r.CanceledAt
	}
	if !r.UpdatedAt.IsZero() {
		t := r.UpdatedAt
		return &t
	}
	return nil
}

func cleanupActivationMatches(state string, activationCount, deviceSeatCount int) bool {
	used := activationCount > 0 || deviceSeatCount > 0
	switch state {
	case "activated":
		return used
	case "unactivated":
		return !used
	default:
		return true
	}
}

func cleanupRowMatchesFilter(row *licenseCleanupRow, f LicenseCleanupFilter, types []model.LicenseCleanupType, now time.Time) (model.LicenseCleanupType, *time.Time, bool) {
	typ := model.LicenseCleanupTypeFor(row.license(), now)
	if typ == "" || !containsLicenseCleanupType(types, typ) {
		return typ, nil, false
	}

	invalidatedAt := cleanupEffectiveEndAt(row)
	if f.InvalidatedFrom != nil && (invalidatedAt == nil || invalidatedAt.Before(*f.InvalidatedFrom)) {
		return typ, invalidatedAt, false
	}
	if f.InvalidatedTo != nil && (invalidatedAt == nil || invalidatedAt.After(*f.InvalidatedTo)) {
		return typ, invalidatedAt, false
	}
	if !cleanupActivationMatches(f.ActivationState, row.ActivationCount, row.DeviceSeatCount) {
		return typ, invalidatedAt, false
	}
	if f.MinDeviceSeats != nil && row.DeviceSeatCount < *f.MinDeviceSeats {
		return typ, invalidatedAt, false
	}
	if f.MaxDeviceSeats != nil && row.DeviceSeatCount > *f.MaxDeviceSeats {
		return typ, invalidatedAt, false
	}
	return typ, invalidatedAt, true
}

func licenseCleanupSelectionToken(productID string, ids []string) string {
	ordered := append([]string(nil), ids...)
	sort.Strings(ordered)
	h := sha256.New()
	_, _ = h.Write([]byte("license-cleanup-v1\x00"))
	_, _ = h.Write([]byte(productID))
	for _, id := range ordered {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(id))
	}
	return "v1:" + hex.EncodeToString(h.Sum(nil))
}

func loadLicenseCleanupRows(ctx context.Context, db bun.IDB, f LicenseCleanupFilter, types []model.LicenseCleanupType, now time.Time) ([]licenseCleanupRow, error) {
	productID := strings.TrimSpace(f.ProductID)
	q := db.NewSelect().
		TableExpr("licenses AS l").
		Join("LEFT JOIN plans AS p ON p.id = l.plan_id").
		Join("LEFT JOIN products AS pr ON pr.id = l.product_id").
		ColumnExpr("l.id AS id").
		ColumnExpr("l.product_id AS product_id").
		ColumnExpr("COALESCE(pr.name, '') AS product_name").
		ColumnExpr("l.plan_id AS plan_id").
		ColumnExpr("COALESCE(p.name, '') AS plan_name").
		ColumnExpr("COALESCE(p.grace_days, 0) AS plan_grace_days").
		ColumnExpr("COALESCE(p.trial_fallback_plan_id, '') AS plan_trial_fallback_plan_id").
		ColumnExpr("COALESCE(l.batch_id, '') AS batch_id").
		ColumnExpr("l.email AS email").
		ColumnExpr("l.status AS status").
		ColumnExpr("l.valid_until AS valid_until").
		ColumnExpr("l.canceled_at AS canceled_at").
		ColumnExpr("l.created_at AS created_at").
		ColumnExpr("l.updated_at AS updated_at").
		ColumnExpr("COALESCE(l.notes, '') AS notes").
		ColumnExpr("l.activation_term_minutes AS activation_term_minutes").
		ColumnExpr("l.activation_term_days AS activation_term_days").
		ColumnExpr("COALESCE(l.activation_term_scope, 'license') AS activation_term_scope").
		ColumnExpr("COALESCE(l.payment_provider, '') AS payment_provider").
		ColumnExpr("COALESCE(l.stripe_customer_id, '') AS stripe_customer_id").
		ColumnExpr("COALESCE(l.stripe_subscription_id, '') AS stripe_subscription_id").
		ColumnExpr("COALESCE(l.paypal_subscription_id, '') AS paypal_subscription_id").
		ColumnExpr("COALESCE(l.stripe_payment_intent_id, '') AS stripe_payment_intent_id").
		ColumnExpr("COALESCE(l.stripe_checkout_session_id, '') AS stripe_checkout_session_id").
		ColumnExpr("COALESCE(l.signup_source, '') AS signup_source").
		ColumnExpr("COALESCE(l.license_key, '') AS license_key").
		ColumnExpr("l.license_key_encrypted AS license_key_encrypted").
		ColumnExpr("(SELECT COUNT(*) FROM activations AS a WHERE a.license_id = l.id)::int AS activation_count").
		ColumnExpr("(SELECT COUNT(*) FROM device_seats AS ds WHERE ds.license_id = l.id)::int AS device_seat_count").
		ColumnExpr("(SELECT COUNT(*) FROM floating_sessions AS fs WHERE fs.license_id = l.id AND fs.expires_at > now())::int AS active_session_count").
		ColumnExpr("EXISTS (SELECT 1 FROM subscriptions AS sub WHERE sub.license_id = l.id) AS has_subscription").
		Where("l.product_id = ?", productID)

	if planID := strings.TrimSpace(f.PlanID); planID != "" {
		q = q.Where("l.plan_id = ?", planID)
	}
	if batchID := strings.TrimSpace(f.BatchID); batchID != "" {
		q = q.Where("l.batch_id = ?", batchID)
	}
	if notes := strings.TrimSpace(f.Notes); notes != "" {
		term := "%" + escapeLike(notes) + "%"
		q = q.Where("COALESCE(l.notes, '') ILIKE ? ESCAPE '\\'", term)
	}
	if f.CreatedFrom != nil {
		q = q.Where("l.created_at >= ?", *f.CreatedFrom)
	}
	if f.CreatedTo != nil {
		q = q.Where("l.created_at <= ?", *f.CreatedTo)
	}
	typeWhere, typeArgs := cleanupTypeWhere(types, now)
	q = q.Where(typeWhere, typeArgs...)
	q = q.OrderExpr("l.created_at DESC, l.id DESC")

	var rows []licenseCleanupRow
	if err := q.Scan(ctx, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// PreviewLicenseCleanup computes the cleanup preview without changing any
// license, seat or activation row. All eligibility decisions come from
// model.AssessLicenseCleanup.
func (s *Store) PreviewLicenseCleanup(ctx context.Context, f LicenseCleanupFilter) (*LicenseCleanupPreview, error) {
	productID := strings.TrimSpace(f.ProductID)
	if productID == "" {
		return nil, ErrLicenseCleanupProductRequired
	}
	now := time.Now().UTC()
	types := normalizeLicenseCleanupTypes(f.Types)

	rows, err := loadLicenseCleanupRows(ctx, s.DB, f, types, now)
	if err != nil {
		return nil, err
	}

	preview := &LicenseCleanupPreview{
		ByStatus: make(map[string]int),
		ByType:   make(map[model.LicenseCleanupType]int),
		ByReason: make(map[model.LicenseCleanupReason]int),
		Limit:    f.Limit,
		Offset:   f.Offset,
	}
	items := make([]*LicenseCleanupCandidate, 0, len(rows))
	eligibleIDs := make([]string, 0, len(rows))

	for i := range rows {
		row := &rows[i]
		typ, invalidatedAt, ok := cleanupRowMatchesFilter(row, f, types, now)
		if !ok {
			continue
		}
		lic := row.license()

		keyForDisplay := &model.License{
			ID:                  row.ID,
			LicenseKey:          row.LicenseKey,
			LicenseKeyEncrypted: row.LicenseKeyEncrypted,
		}
		display := license.DisplayKey(s.DecryptLicenseKey(keyForDisplay))
		row.LicenseKey = ""
		row.LicenseKeyEncrypted = nil

		assessment := model.AssessLicenseCleanup(lic, row.HasSubscription, now)
		preview.Total++
		preview.ByStatus[row.Status]++
		preview.ByType[typ]++
		if assessment.Deletable {
			preview.Eligible++
			preview.ReleasedDeviceSeats += row.DeviceSeatCount
			eligibleIDs = append(eligibleIDs, row.ID)
		} else {
			preview.Protected++
			preview.ByReason[assessment.Reason]++
		}

		items = append(items, &LicenseCleanupCandidate{
			ID:                 row.ID,
			ProductID:          row.ProductID,
			ProductName:        row.ProductName,
			PlanID:             row.PlanID,
			PlanName:           row.PlanName,
			BatchID:            row.BatchID,
			Email:              row.Email,
			Status:             row.Status,
			CleanupType:        typ,
			ValidUntil:         row.ValidUntil,
			InvalidatedAt:      invalidatedAt,
			CreatedAt:          row.CreatedAt,
			Notes:              row.Notes,
			ActivationCount:    row.ActivationCount,
			DeviceSeatCount:    row.DeviceSeatCount,
			ActiveSessionCount: row.ActiveSessionCount,
			Deletable:          assessment.Deletable,
			Reason:             assessment.Reason,
			LicenseKeyPrefix:   display.Prefix,
			LicenseKeyHint:     display.Hint,
			LicenseKeyMasked:   display.Masked,
		})
	}

	if len(eligibleIDs) > 0 {
		preview.SelectionToken = licenseCleanupSelectionToken(productID, eligibleIDs)
	}

	offset := max(f.Offset, 0)
	limit := f.Limit
	if limit <= 0 {
		limit = len(items)
	}
	if offset > len(items) {
		offset = len(items)
	}
	end := min(offset+limit, len(items))
	preview.Offset = offset
	preview.Limit = limit
	preview.Items = items[offset:end]
	return preview, nil
}

type licenseCleanupScopeRow struct {
	ID string `bun:"id"`
}

func normalizeLicenseCleanupSelectedIDs(raw []string) ([]string, string) {
	ids := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, value := range raw {
		id := strings.TrimSpace(value)
		if id == "" {
			return nil, "license_ids must not contain an empty id"
		}
		if _, ok := seen[id]; ok {
			return nil, "license_ids must not contain duplicates"
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids, ""
}

func cleanupTypeStrings(types []model.LicenseCleanupType) []string {
	out := make([]string, 0, len(types))
	for _, typ := range types {
		out = append(out, string(typ))
	}
	return out
}

// CleanupLicenses deletes an explicitly selected or fully filtered set of
// server-assessed ended licenses in one transaction. The supplied selection
// token must still match the eligible set; otherwise the operation refuses to
// run so a stale preview can never widen or silently narrow a destructive
// request.
func (s *Store) CleanupLicenses(ctx context.Context, input LicenseCleanupBulkInput) (*LicenseCleanupBulkResult, error) {
	productID := strings.TrimSpace(input.Filter.ProductID)
	if productID == "" {
		return nil, ErrLicenseCleanupProductRequired
	}
	input.Filter.ProductID = productID

	mode := input.SelectionMode
	if mode != LicenseCleanupSelectionSelected && mode != LicenseCleanupSelectionAll {
		return nil, &LicenseCleanupSelectionError{Problem: "selection_mode must be selected or all"}
	}
	selectionToken := strings.TrimSpace(input.SelectionToken)
	if selectionToken == "" {
		return nil, &LicenseCleanupSelectionError{Problem: "selection_token is required; refresh the cleanup preview"}
	}
	if input.ConfirmCount <= 0 {
		return nil, &LicenseCleanupSelectionError{Problem: "confirm_count must be greater than zero"}
	}

	selectedIDs := make([]string, 0, len(input.LicenseIDs))
	switch mode {
	case LicenseCleanupSelectionSelected:
		var problem string
		selectedIDs, problem = normalizeLicenseCleanupSelectedIDs(input.LicenseIDs)
		if problem != "" {
			return nil, &LicenseCleanupSelectionError{Problem: problem}
		}
		if len(selectedIDs) == 0 {
			return nil, &LicenseCleanupSelectionError{Problem: "license_ids is required when selection_mode is selected"}
		}
		if input.ConfirmCount != len(selectedIDs) {
			return nil, &LicenseCleanupSelectionError{Problem: "confirm_count does not match the number of selected licenses"}
		}
		if len(selectedIDs) > model.MaxLicenseCleanupBatch {
			return nil, &LicenseCleanupLimitError{Count: len(selectedIDs), Limit: model.MaxLicenseCleanupBatch}
		}
	case LicenseCleanupSelectionAll:
		if len(input.LicenseIDs) > 0 {
			return nil, &LicenseCleanupSelectionError{Problem: "license_ids must be empty when selection_mode is all"}
		}
		if input.ConfirmCount > model.MaxLicenseCleanupBatch {
			return nil, &LicenseCleanupLimitError{Count: input.ConfirmCount, Limit: model.MaxLicenseCleanupBatch}
		}
	}

	reason := strings.TrimSpace(input.Meta.Reason)
	var result *LicenseCleanupBulkResult
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		now := time.Now().UTC()
		types := normalizeLicenseCleanupTypes(input.Filter.Types)
		rows, err := loadLicenseCleanupRows(ctx, tx, input.Filter, types, now)
		if err != nil {
			return err
		}

		eligibleIDs := make([]string, 0, len(rows))
		eligibleSet := make(map[string]bool, len(rows))
		protectedReasons := make(map[string]string)
		for i := range rows {
			row := &rows[i]
			if _, _, ok := cleanupRowMatchesFilter(row, input.Filter, types, now); !ok {
				continue
			}
			assessment := model.AssessLicenseCleanup(row.license(), row.HasSubscription, now)
			if assessment.Deletable {
				eligibleIDs = append(eligibleIDs, row.ID)
				eligibleSet[row.ID] = true
				continue
			}
			reasonCode := string(assessment.Reason)
			if reasonCode == "" {
				reasonCode = string(model.LicenseCleanupReasonInvalidStatus)
			}
			protectedReasons[row.ID] = reasonCode
		}

		currentToken := ""
		if len(eligibleIDs) > 0 {
			currentToken = licenseCleanupSelectionToken(productID, eligibleIDs)
		}
		if selectionToken != currentToken {
			return &LicenseCleanupScopeChangedError{Reason: "the eligible license set changed since the preview"}
		}

		targetIDs := make([]string, 0)
		skipped := make([]LicenseCleanupSkippedItem, 0)
		requestedCount := 0
		switch mode {
		case LicenseCleanupSelectionAll:
			requestedCount = len(eligibleIDs)
			if input.ConfirmCount != requestedCount {
				return &LicenseCleanupSelectionError{Problem: "confirm_count does not match the eligible license count"}
			}
			if requestedCount > model.MaxLicenseCleanupBatch {
				return &LicenseCleanupLimitError{Count: requestedCount, Limit: model.MaxLicenseCleanupBatch}
			}
			targetIDs = append(targetIDs, eligibleIDs...)
		case LicenseCleanupSelectionSelected:
			requestedCount = len(selectedIDs)
			needsLookup := make([]string, 0)
			for _, id := range selectedIDs {
				if eligibleSet[id] || protectedReasons[id] != "" {
					continue
				}
				needsLookup = append(needsLookup, id)
			}
			lookupReasons := make(map[string]string, len(needsLookup))
			if len(needsLookup) > 0 {
				var scopeRows []licenseCleanupScopeRow
				if err := tx.NewSelect().Model((*model.License)(nil)).
					Column("id").
					Where("id IN (?)", bun.In(needsLookup)).
					Scan(ctx, &scopeRows); err != nil {
					return err
				}
				found := make(map[string]bool, len(scopeRows))
				for _, row := range scopeRows {
					found[row.ID] = true
				}
				for _, id := range needsLookup {
					if !found[id] {
						lookupReasons[id] = LicenseCleanupSkipNotFound
					} else {
						lookupReasons[id] = LicenseCleanupSkipOutOfScope
					}
				}
			}
			for _, id := range selectedIDs {
				if eligibleSet[id] {
					targetIDs = append(targetIDs, id)
					continue
				}
				reasonCode := protectedReasons[id]
				if reasonCode == "" {
					reasonCode = lookupReasons[id]
				}
				if reasonCode == "" {
					reasonCode = LicenseCleanupSkipOutOfScope
				}
				skipped = append(skipped, LicenseCleanupSkippedItem{LicenseID: id, Reason: reasonCode})
			}
		}

		batchOperationID := newID()
		meta := input.Meta
		meta.Reason = reason
		meta.BatchOperationID = batchOperationID
		actorType := strings.TrimSpace(meta.ActorType)
		if actorType == "" {
			actorType = "admin"
		}
		meta.ActorType = actorType

		sort.Strings(targetIDs)
		deletedIDs := make([]string, 0, len(targetIDs))
		releasedSeats := 0
		for _, id := range targetIDs {
			deleted, err := s.deleteLicenseIn(ctx, tx, id, meta, now)
			if err != nil {
				if errors.Is(err, ErrLicenseNotFound) {
					return &LicenseCleanupScopeChangedError{Reason: "a selected license no longer exists"}
				}
				var notDeletable *LicenseNotDeletableError
				if errors.As(err, &notDeletable) {
					return &LicenseCleanupScopeChangedError{
						Reason: "a selected license is no longer eligible (" + string(notDeletable.Reason) + ")",
					}
				}
				return err
			}
			deletedIDs = append(deletedIDs, deleted.LicenseID)
			releasedSeats += deleted.ReleasedDeviceSeats
		}

		completedAt := time.Now().UTC()
		filterSnapshot := map[string]any{
			"product_id":       productID,
			"plan_id":          strings.TrimSpace(input.Filter.PlanID),
			"batch_id":         strings.TrimSpace(input.Filter.BatchID),
			"notes":            strings.TrimSpace(input.Filter.Notes),
			"types":            cleanupTypeStrings(types),
			"activation_state": strings.TrimSpace(input.Filter.ActivationState),
		}
		if input.Filter.CreatedFrom != nil {
			filterSnapshot["created_from"] = input.Filter.CreatedFrom.UTC().Format(time.RFC3339Nano)
		}
		if input.Filter.CreatedTo != nil {
			filterSnapshot["created_to"] = input.Filter.CreatedTo.UTC().Format(time.RFC3339Nano)
		}
		if input.Filter.InvalidatedFrom != nil {
			filterSnapshot["invalidated_from"] = input.Filter.InvalidatedFrom.UTC().Format(time.RFC3339Nano)
		}
		if input.Filter.InvalidatedTo != nil {
			filterSnapshot["invalidated_to"] = input.Filter.InvalidatedTo.UTC().Format(time.RFC3339Nano)
		}
		if input.Filter.MinDeviceSeats != nil {
			filterSnapshot["min_device_seats"] = *input.Filter.MinDeviceSeats
		}
		if input.Filter.MaxDeviceSeats != nil {
			filterSnapshot["max_device_seats"] = *input.Filter.MaxDeviceSeats
		}
		changes := map[string]any{
			"batch_operation_id":    batchOperationID,
			"selection_mode":        string(mode),
			"selection_token":       selectionToken,
			"filter":                filterSnapshot,
			"requested_count":       requestedCount,
			"deleted_count":         len(deletedIDs),
			"skipped_count":         len(skipped),
			"released_device_seats": releasedSeats,
			"deleted_license_ids":   deletedIDs,
			"skipped_items":         skipped,
			"completed_at":          completedAt,
		}
		if reason != "" {
			changes["reason"] = reason
		}
		if err := insertAuditIn(ctx, tx, &model.AuditLog{
			Entity:    model.AuditEntityLicenseCleanup,
			EntityID:  batchOperationID,
			Action:    model.AuditActionLicenseCleanupCompleted,
			ActorType: actorType,
			ActorID:   meta.ActorID,
			IPAddress: meta.IPAddress,
			ProductID: productID,
			Changes:   changes,
		}); err != nil {
			return err
		}

		result = &LicenseCleanupBulkResult{
			BatchOperationID:    batchOperationID,
			RequestedCount:      requestedCount,
			DeletedCount:        len(deletedIDs),
			SkippedCount:        len(skipped),
			ReleasedDeviceSeats: releasedSeats,
			DeletedLicenseIDs:   deletedIDs,
			SkippedItems:        skipped,
			CompletedAt:         completedAt,
		}
		return nil
	})
	return result, err
}

// DeleteLicense permanently deletes one server-assessed ended license and its
// cascading rows. The deletion audit is written in the same transaction first,
// so a failed audit rolls the deletion back.
func (s *Store) DeleteLicense(ctx context.Context, id string, meta LicenseDeletionMeta) (*LicenseDeletionResult, error) {
	var result *LicenseDeletionResult
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		var err error
		result, err = s.deleteLicenseIn(ctx, tx, id, meta, time.Now().UTC())
		return err
	})
	return result, err
}

func (s *Store) deleteLicenseIn(ctx context.Context, tx bun.IDB, id string, meta LicenseDeletionMeta, now time.Time) (*LicenseDeletionResult, error) {
	lic, err := LockLicenseIn(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLicenseNotFound
	}
	if err != nil {
		return nil, err
	}

	plan := new(model.Plan)
	if err := tx.NewSelect().Model(plan).Where("id = ?", lic.PlanID).For("SHARE").Scan(ctx); err != nil {
		return nil, err
	}
	lic.Plan = plan

	hasSubscription, err := tx.NewSelect().Model((*model.Subscription)(nil)).
		Where("license_id = ?", id).Exists(ctx)
	if err != nil {
		return nil, err
	}
	assessment := model.AssessLicenseCleanup(lic, hasSubscription, now)
	if !assessment.Deletable {
		return nil, &LicenseNotDeletableError{Reason: assessment.Reason}
	}

	activationCount, err := tx.NewSelect().Model((*model.Activation)(nil)).
		Where("license_id = ?", id).Count(ctx)
	if err != nil {
		return nil, err
	}
	deviceSeatCount, err := tx.NewSelect().Model((*model.DeviceSeat)(nil)).
		Where("license_id = ?", id).Count(ctx)
	if err != nil {
		return nil, err
	}

	display := license.DisplayKey(s.DecryptLicenseKey(lic))
	reason := strings.TrimSpace(meta.Reason)
	batchOperationID := strings.TrimSpace(meta.BatchOperationID)
	changes := map[string]any{
		"license_id":         lic.ID,
		"product_id":         lic.ProductID,
		"plan_id":            lic.PlanID,
		"batch_id":           lic.BatchID,
		"email":              lic.Email,
		"license_key_masked": display.Masked,
		"status_before":      lic.Status,
		"valid_until":        lic.ValidUntil,
		"created_at":         lic.CreatedAt,
		"activation_count":   activationCount,
		"device_seat_count":  deviceSeatCount,
		"deleted_at":         now,
	}
	if display.Prefix != "" {
		changes["license_key_prefix"] = display.Prefix
	}
	if display.Hint != "" {
		changes["license_key_hint"] = display.Hint
	}
	if reason != "" {
		changes["reason"] = reason
	}
	if batchOperationID != "" {
		changes["batch_operation_id"] = batchOperationID
	}

	actorType := strings.TrimSpace(meta.ActorType)
	if actorType == "" {
		actorType = "admin"
	}
	audit := &model.AuditLog{
		Entity:    model.AuditEntityLicense,
		EntityID:  lic.ID,
		Action:    model.AuditActionLicenseDeleted,
		ActorType: actorType,
		ActorID:   meta.ActorID,
		IPAddress: meta.IPAddress,
		ProductID: lic.ProductID,
		Changes:   changes,
	}
	if err := insertAuditIn(ctx, tx, audit); err != nil {
		return nil, err
	}

	res, err := tx.NewDelete().Model((*model.License)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrLicenseNotFound
	}

	return &LicenseDeletionResult{
		LicenseID:           lic.ID,
		ProductID:           lic.ProductID,
		PlanID:              lic.PlanID,
		BatchID:             lic.BatchID,
		Email:               lic.Email,
		Status:              lic.Status,
		ValidUntil:          lic.ValidUntil,
		CreatedAt:           lic.CreatedAt,
		ActivationCount:     activationCount,
		ReleasedDeviceSeats: deviceSeatCount,
		LicenseKeyPrefix:    display.Prefix,
		LicenseKeyHint:      display.Hint,
		LicenseKeyMasked:    display.Masked,
		DeletedAt:           now,
	}, nil
}
