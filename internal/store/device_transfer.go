package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

var (
	ErrDeviceTransferActivationNotFound = errors.New("device transfer activation not found")
	ErrDeviceTransferPolicyNotFound     = errors.New("device transfer policy not found")
)

const (
	deviceTransferReasonDisabled = "transfer_disabled"
	deviceTransferReasonCooldown = "cooldown"
	deviceTransferReasonQuota    = "quota_exceeded"
	deviceTransferReasonReview   = "review_required"
)

// ListDeviceTransferPolicies returns configured rows in broad-to-narrow
// order. A product filter keeps system, that product, its plans and its
// licences.
func (s *Store) ListDeviceTransferPolicies(ctx context.Context, productID string) ([]*model.DeviceTransferPolicy, error) {
	where := "TRUE"
	args := make([]any, 0, 3)
	if productID != "" {
		where = `(scope_type = 'system'
			OR (scope_type = 'product' AND scope_id = ?)
			OR (scope_type = 'plan' AND EXISTS (
				SELECT 1 FROM plans p WHERE p.id = device_transfer_policies.scope_id AND p.product_id = ?
			))
			OR (scope_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = device_transfer_policies.scope_id AND l.product_id = ?
			)))`
		args = append(args, productID, productID, productID)
	}
	var out []*model.DeviceTransferPolicy
	err := s.DB.NewRaw(`SELECT scope_type, scope_id, allow_transfer, cooldown_seconds,
		quota_limit, quota_window_minutes, over_limit_action, updated_by, created_at, updated_at
		FROM device_transfer_policies
		WHERE `+where+`
		ORDER BY CASE scope_type WHEN 'system' THEN 0 WHEN 'product' THEN 1
			WHEN 'plan' THEN 2 ELSE 3 END, scope_id ASC`, args...).Scan(ctx, &out)
	return ensureSlice(out), err
}

func effectiveDeviceTransferPolicyIn(ctx context.Context, db bun.IDB, productID, planID, licenseID string) (*model.DeviceTransferPolicy, error) {
	out := model.DefaultDeviceTransferPolicy()
	args := make([]any, 0, 3)
	clauses := []string{"scope_type = 'system'"}
	if productID != "" {
		clauses = append(clauses, "(scope_type = 'product' AND scope_id = ?)")
		args = append(args, productID)
	}
	if planID != "" {
		clauses = append(clauses, "(scope_type = 'plan' AND scope_id = ?)")
		args = append(args, planID)
	}
	if licenseID != "" {
		clauses = append(clauses, "(scope_type = 'license' AND scope_id = ?)")
		args = append(args, licenseID)
	}
	var rows []model.DeviceTransferPolicy
	query := `SELECT scope_type, scope_id, allow_transfer, cooldown_seconds,
		quota_limit, quota_window_minutes, over_limit_action,
		updated_by, created_at, updated_at
		FROM device_transfer_policies
		WHERE ` + strings.Join(clauses, " OR ") + `
		ORDER BY CASE scope_type WHEN 'system' THEN 0 WHEN 'product' THEN 1
			WHEN 'plan' THEN 2 ELSE 3 END, scope_id ASC`
	if err := db.NewRaw(query, args...).Scan(ctx, &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		out = row
	}
	return &out, nil
}

// EffectiveDeviceTransferPolicy resolves the inheriting policy without
// mutating anything. It is used by the admin UI and by deactivation.
func (s *Store) EffectiveDeviceTransferPolicy(ctx context.Context, productID, planID, licenseID string) (*model.DeviceTransferPolicy, error) {
	return effectiveDeviceTransferPolicyIn(ctx, s.DB, productID, planID, licenseID)
}

func (s *Store) UpsertDeviceTransferPolicy(ctx context.Context, p *model.DeviceTransferPolicy) (*model.DeviceTransferPolicy, error) {
	now := time.Now().UTC()
	var out model.DeviceTransferPolicy
	err := s.DB.NewRaw(`INSERT INTO device_transfer_policies
		(scope_type, scope_id, allow_transfer, cooldown_seconds, quota_limit,
		 quota_window_minutes, over_limit_action, updated_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scope_type, scope_id) DO UPDATE SET
		 allow_transfer = EXCLUDED.allow_transfer,
		 cooldown_seconds = EXCLUDED.cooldown_seconds,
		 quota_limit = EXCLUDED.quota_limit,
		 quota_window_minutes = EXCLUDED.quota_window_minutes,
		 over_limit_action = EXCLUDED.over_limit_action,
		 updated_by = EXCLUDED.updated_by,
		 updated_at = EXCLUDED.updated_at
		RETURNING scope_type, scope_id, allow_transfer, cooldown_seconds, quota_limit,
		 quota_window_minutes, over_limit_action, updated_by, created_at, updated_at`,
		p.ScopeType, p.ScopeID, p.AllowTransfer, p.CooldownSeconds, p.QuotaLimit,
		p.QuotaWindowMinutes, p.OverLimitAction, p.UpdatedBy, now, now).Scan(ctx, &out)
	return &out, err
}

func (s *Store) DeleteDeviceTransferPolicy(ctx context.Context, scopeType, scopeID string) error {
	res, err := s.DB.NewDelete().Model((*model.DeviceTransferPolicy)(nil)).
		Where("scope_type = ? AND scope_id = ?", scopeType, scopeID).Exec(ctx)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrDeviceTransferPolicyNotFound
	}
	return nil
}

// DeviceTransferResult is the transaction outcome for one device release.
type DeviceTransferResult struct {
	Deleted           bool
	DeviceSeatID      string
	DeviceRef         string
	IdentifierType    string
	Event             *model.DeviceTransferEvent
	RetryAfterSeconds int
}

// DeactivateDeviceWithTransferPolicy atomically evaluates the effective
// transfer policy, records an admin-visible attempt, and removes the
// activation only when allowed. Non-device identifiers keep the legacy
// deactivation path and do not enter the device-transfer policy.
func (s *Store) DeactivateDeviceWithTransferPolicy(ctx context.Context, licenseID, identifier, keySeatID, ip string) (*DeviceTransferResult, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var lic struct {
		ProductID string `bun:"product_id"`
		PlanID    string `bun:"plan_id"`
	}
	if err := tx.NewRaw(`SELECT product_id, plan_id FROM licenses WHERE id = ? FOR UPDATE`, licenseID).Scan(ctx, &lic); err != nil {
		return nil, err
	}
	var now time.Time
	if err := tx.NewRaw(`SELECT now()`).Scan(ctx, &now); err != nil {
		return nil, err
	}

	var act struct {
		ID             string `bun:"id"`
		IdentifierType string `bun:"identifier_type"`
		SeatID         string `bun:"seat_id"`
		DeviceSeatID   string `bun:"device_seat_id"`
	}
	err = tx.NewRaw(`SELECT id, identifier_type, COALESCE(seat_id, '') AS seat_id,
		COALESCE(device_seat_id, '') AS device_seat_id
		FROM activations WHERE license_id = ? AND identifier = ? FOR UPDATE`,
		licenseID, identifier).Scan(ctx, &act)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && keySeatID != "" && act.SeatID != keySeatID) {
		return nil, ErrDeviceTransferActivationNotFound
	}
	if err != nil {
		return nil, err
	}

	result := &DeviceTransferResult{
		DeviceSeatID: act.DeviceSeatID, IdentifierType: act.IdentifierType,
	}
	if act.IdentifierType == "device" {
		result.DeviceRef = model.DeviceSeatReference(identifier)
	}

	if act.IdentifierType != "device" {
		if _, err := tx.NewRaw(`DELETE FROM activations WHERE id = ?`, act.ID).Exec(ctx); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		result.Deleted = true
		return result, nil
	}

	policy, err := effectiveDeviceTransferPolicyIn(ctx, tx, lic.ProductID, lic.PlanID, licenseID)
	if err != nil {
		return nil, err
	}
	event := &model.DeviceTransferEvent{
		ID: newID(), LicenseID: licenseID, ProductID: lic.ProductID,
		DeviceRef: result.DeviceRef, IPAddress: ip,
		Decision: model.DeviceTransferDecisionAllowed, ReasonCode: "allowed",
		PolicyScopeType: policy.ScopeType, PolicyScopeID: policy.ScopeID,
		CreatedAt: now,
	}

	recordDecision := func(decision, reason string, retry int) (*DeviceTransferResult, error) {
		event.Decision, event.ReasonCode = decision, reason
		if _, err := tx.NewInsert().Model(event).Exec(ctx); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		result.Event = event
		result.RetryAfterSeconds = retry
		return result, nil
	}

	if !policy.AllowTransfer {
		return recordDecision(model.DeviceTransferDecisionDenied, deviceTransferReasonDisabled, 0)
	}

	if policy.CooldownSeconds > 0 {
		var last sql.NullTime
		if err := tx.NewRaw(`SELECT MAX(created_at) FROM device_transfer_events
			WHERE license_id = ? AND decision = 'allowed'`, licenseID).Scan(ctx, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			readyAt := last.Time.Add(time.Duration(policy.CooldownSeconds) * time.Second)
			if now.Before(readyAt) {
				retry := max(1, int(math.Ceil(readyAt.Sub(now).Seconds())))
				return recordDecision(model.DeviceTransferDecisionDenied, deviceTransferReasonCooldown, retry)
			}
		}
	}

	if policy.QuotaLimit > 0 {
		windowStart := now.Add(-time.Duration(policy.QuotaWindowMinutes) * time.Minute)
		var count int
		if err := tx.NewRaw(`SELECT COUNT(*) FROM device_transfer_events
			WHERE license_id = ? AND decision = 'allowed' AND created_at >= ?`,
			licenseID, windowStart).Scan(ctx, &count); err != nil {
			return nil, err
		}
		if count >= policy.QuotaLimit {
			retry := 0
			var oldest time.Time
			if err := tx.NewRaw(`SELECT created_at FROM device_transfer_events
				WHERE license_id = ? AND decision = 'allowed' AND created_at >= ?
				ORDER BY created_at ASC LIMIT 1`, licenseID, windowStart).Scan(ctx, &oldest); err == nil {
				readyAt := oldest.Add(time.Duration(policy.QuotaWindowMinutes) * time.Minute)
				retry = max(1, int(math.Ceil(readyAt.Sub(now).Seconds())))
			}
			if policy.OverLimitAction == model.DeviceTransferActionReview {
				return recordDecision(model.DeviceTransferDecisionReviewRequired, deviceTransferReasonReview, retry)
			}
			return recordDecision(model.DeviceTransferDecisionDenied, deviceTransferReasonQuota, retry)
		}
	}

	if _, err := tx.NewRaw(`DELETE FROM activations WHERE id = ?`, act.ID).Exec(ctx); err != nil {
		return nil, err
	}
	if _, err := tx.NewInsert().Model(event).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	result.Deleted = true
	result.Event = event
	return result, nil
}

type DeviceTransferFilter struct {
	ProductID string
	LicenseID string
	Decision  string
	Offset    int
	Limit     int
}

func (s *Store) ListDeviceTransferEvents(ctx context.Context, f DeviceTransferFilter) ([]*model.DeviceTransferEvent, int, error) {
	q := s.DB.NewSelect().Model((*model.DeviceTransferEvent)(nil))
	if f.ProductID != "" {
		q = q.Where("product_id = ?", f.ProductID)
	}
	if f.LicenseID != "" {
		q = q.Where("license_id = ?", f.LicenseID)
	}
	if f.Decision != "" {
		q = q.Where("decision = ?", f.Decision)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var rows []*model.DeviceTransferEvent
	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	err = q.OrderExpr("created_at DESC, id DESC").Limit(limit).Offset(max(f.Offset, 0)).Scan(ctx, &rows)
	return ensureSlice(rows), total, err
}
