package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

var (
	ErrEmergencySwitchActive   = errors.New("an active emergency switch already exists for this operation")
	ErrEmergencySwitchNotFound = errors.New("emergency switch not found")
	ErrEmergencySwitchInactive = errors.New("emergency switch is already revoked")
)

type EmergencySwitchFilter struct {
	Operation  string
	ActiveOnly bool
	Offset     int
	Limit      int
}

func (s *Store) ListEmergencySwitches(ctx context.Context, f EmergencySwitchFilter) ([]*model.EmergencySwitch, int, error) {
	q := s.DB.NewSelect().Model((*model.EmergencySwitch)(nil))
	if op := strings.TrimSpace(f.Operation); op != "" {
		q = q.Where("emergency_switch.operation = ?", op)
	}
	if f.ActiveOnly {
		q = q.Where("emergency_switch.revoked_at IS NULL AND emergency_switch.starts_at <= now() AND emergency_switch.expires_at > now()")
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.EmergencySwitch
	err = q.OrderExpr("emergency_switch.created_at DESC, emergency_switch.id ASC").
		Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	return ensureSlice(out), total, err
}

// CreateEmergencySwitch serializes creation per operation so two
// administrators cannot create overlapping active pauses.
func (s *Store) CreateEmergencySwitch(ctx context.Context, sw *model.EmergencySwitch) error {
	if sw.ID == "" {
		sw.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if sw.StartsAt.IsZero() {
		sw.StartsAt = now
	}
	if sw.CreatedAt.IsZero() {
		sw.CreatedAt = now
	}
	sw.UpdatedAt = now
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewRaw(`SELECT pg_advisory_xact_lock(hashtext(?))`,
			"emergency:"+sw.Operation).Exec(ctx); err != nil {
			return err
		}
		var exists bool
		if err := tx.NewRaw(`SELECT EXISTS (
			SELECT 1 FROM emergency_switches
			WHERE operation = ? AND revoked_at IS NULL
			  AND starts_at < ? AND expires_at > ?
		)`, sw.Operation, sw.ExpiresAt, sw.StartsAt).Scan(ctx, &exists); err != nil {
			return err
		}
		if exists {
			return ErrEmergencySwitchActive
		}
		_, err := tx.NewInsert().Model(sw).Exec(ctx)
		return err
	})
}

func (s *Store) RevokeEmergencySwitch(ctx context.Context, id, revokedBy, reason string) (*model.EmergencySwitch, error) {
	var out model.EmergencySwitch
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := tx.NewSelect().Model(&out).Where("id = ?", id).For("UPDATE").Scan(ctx); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrEmergencySwitchNotFound
			}
			return err
		}
		if out.RevokedAt != nil {
			return ErrEmergencySwitchInactive
		}
		now := time.Now().UTC()
		_, err := tx.NewUpdate().Model((*model.EmergencySwitch)(nil)).
			Set("revoked_by = ?", revokedBy).
			Set("revoked_at = ?", now).
			Set("revoked_reason = ?", reason).
			Set("updated_at = ?", now).
			Where("id = ?", id).Exec(ctx)
		if err != nil {
			return err
		}
		out.RevokedBy, out.RevokedAt, out.RevokedReason, out.UpdatedAt = revokedBy, &now, reason, now
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ActiveEmergencySwitches(ctx context.Context, at time.Time) ([]*model.EmergencySwitch, error) {
	var out []*model.EmergencySwitch
	err := s.DB.NewSelect().Model(&out).
		Where("revoked_at IS NULL AND starts_at <= ? AND expires_at > ?", at, at).
		OrderExpr("expires_at DESC").Scan(ctx)
	return ensureSlice(out), err
}
