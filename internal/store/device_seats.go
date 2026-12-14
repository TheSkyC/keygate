package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

var (
	// ErrActivationScopeChanged means the licence was no longer on the
	// device-seat scope when the activation transaction acquired its lock.
	ErrActivationScopeChanged = errors.New("license activation scope changed")
	// ErrDeviceSeatRevoked means an admin revoked this device seat.
	ErrDeviceSeatRevoked = errors.New("device seat revoked")
	// ErrDeviceSeatExpired means the device seat's term has elapsed.
	ErrDeviceSeatExpired = errors.New("device seat expired")
	// ErrDeviceSeatMissing means the activation or seat binding is absent.
	ErrDeviceSeatMissing = errors.New("device seat missing")
	// ErrDeviceSeatInvalidTerm means a device-scoped licence has no term.
	ErrDeviceSeatInvalidTerm = errors.New("device seat activation term is invalid")
	// ErrDeviceFingerprintRequired means a device-seated licence was asked to
	// bind something other than a device fingerprint.
	ErrDeviceFingerprintRequired = errors.New("device fingerprint is required")
	// ErrActivationLimitReached keeps the old activation-limit error text,
	// while giving callers a stable sentinel to inspect.
	ErrActivationLimitReached = errors.New("activation limit reached")
)

// DeviceSeatActivation is the result of taking or restoring a device seat.
type DeviceSeatActivation struct {
	Seat              *model.DeviceSeat
	AlreadyActivated  bool
	SeatCreated       bool
	MovedToMember     bool
	LicenseValidUntil *time.Time
}

func deviceSeatExpired(now, deadline time.Time, graceDays int) bool {
	if graceDays > 0 {
		deadline = deadline.Add(time.Duration(graceDays) * 24 * time.Hour)
	}
	return !now.Before(deadline)
}

// ActivateDeviceSeatForKey takes a device seat or restores the existing one.
// The licence row lock serialises the check, count and seat-number allocation,
// so two devices cannot take the last slot and one device cannot create two
// seats under concurrent activations.
func (s *Store) ActivateDeviceSeatForKey(ctx context.Context, act *model.Activation, maxActivations int, key string, graceDays int) (*DeviceSeatActivation, error) {
	if act.IdentifierType != "device" {
		return nil, ErrDeviceFingerprintRequired
	}
	if act.ID == "" {
		act.ID = newID()
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// This locks the licence row and holds the current limit from its plan.
	// A plan change that lowered the limit cannot be overtaken here.
	_, held, known, err := lockLicenseLimitsIn(ctx, tx, act.LicenseID)
	if err != nil {
		return nil, err
	}
	if known {
		maxActivations = min(maxActivations, held)
	}

	var licRow struct {
		ActivationTermScope   string     `bun:"activation_term_scope"`
		ActivationTermMinutes int        `bun:"activation_term_minutes"`
		ValidUntil            *time.Time `bun:"valid_until"`
	}
	if err := tx.NewRaw(`
		SELECT activation_term_scope, activation_term_minutes, valid_until
		FROM licenses WHERE id = ?`, act.LicenseID).Scan(ctx, &licRow); err != nil {
		return nil, err
	}
	if licRow.ActivationTermScope != model.ActivationTermScopeDevice {
		return nil, ErrActivationScopeChanged
	}
	if licRow.ActivationTermMinutes <= 0 {
		return nil, ErrDeviceSeatInvalidTerm
	}

	if key != "" {
		heldKey, err := keyHeldIn(ctx, tx, act.LicenseID, act.SeatID, key)
		if err != nil {
			return nil, err
		}
		if !heldKey {
			return nil, ErrKeyRevoked
		}
	}

	// Keep the existing activation ownership checks. An owner's key may see
	// every device; a member's key may only use its own devices, with the
	// legacy pre-member-key move still allowed once.
	var existing []struct {
		ID                 string         `bun:"id"`
		SeatID             sql.NullString `bun:"seat_id"`
		PredatesMemberKeys bool           `bun:"predates_member_keys"`
	}
	if err := tx.NewRaw(`
		SELECT id, seat_id, predates_member_keys
		FROM activations
		WHERE license_id = ? AND identifier = ?
		FOR UPDATE`, act.LicenseID, act.Identifier).Scan(ctx, &existing); err != nil {
		return nil, err
	}
	existingActivation := len(existing) > 0
	moved := false
	if existingActivation {
		act.ID = existing[0].ID
		holder := existing[0].SeatID
		switch {
		case key == "" || act.SeatID == "" || holder.String == act.SeatID:
			// The owner's key, or the same member's key, may use this device.
		case holder.Valid || !existing[0].PredatesMemberKeys:
			return nil, ErrDeviceHeld
		default:
			moved = true
		}
	}

	var seat model.DeviceSeat
	err = tx.NewSelect().Model(&seat).
		Where("license_id = ? AND device_identifier = ?", act.LicenseID, act.Identifier).
		For("UPDATE").
		Scan(ctx)
	seatExists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	if seatExists {
		if seat.RevokedAt != nil {
			return nil, ErrDeviceSeatRevoked
		}
		var now time.Time
		if err := tx.NewRaw("SELECT now()").Scan(ctx, &now); err != nil {
			return nil, err
		}
		deadline := model.DeviceSeatEffectiveDeadline(seat.ValidUntil, licRow.ValidUntil)
		if deviceSeatExpired(now, deadline, graceDays) {
			return nil, ErrDeviceSeatExpired
		}

		if existingActivation {
			// Re-upgrade only the binding/touch fields. Timing columns are
			// intentionally never written here.
			if moved {
				if _, err := tx.NewRaw(`
					UPDATE activations
					   SET seat_id = ?, predates_member_keys = false,
					       device_seat_id = ?, last_verified = now(),
					       label = CASE WHEN ? <> '' THEN ? ELSE label END
					 WHERE id = ?`,
					act.SeatID, seat.ID, act.Label, act.Label, act.ID).Exec(ctx); err != nil {
					return nil, err
				}
			} else {
				if _, err := tx.NewRaw(`
					UPDATE activations
					   SET device_seat_id = ?, last_verified = now(),
					       label = CASE WHEN ? <> '' THEN ? ELSE label END
					 WHERE id = ?`,
					seat.ID, act.Label, act.Label, act.ID).Exec(ctx); err != nil {
					return nil, err
				}
			}
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			return &DeviceSeatActivation{
				Seat:              &seat,
				AlreadyActivated:  true,
				MovedToMember:     moved,
				LicenseValidUntil: licRow.ValidUntil,
			}, nil
		}

		if err := claimTrialDeviceIn(ctx, tx, act.LicenseID, act.Identifier); err != nil {
			return nil, err
		}
		act.DeviceSeatID = seat.ID
		if _, err := tx.NewInsert().Model(act).Exec(ctx); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &DeviceSeatActivation{
			Seat:              &seat,
			LicenseValidUntil: licRow.ValidUntil,
		}, nil
	}

	// An activation without a seat is the unsafe legacy-mode -> device-mode
	// switch case. Refuse it rather than silently starting a fresh term.
	if existingActivation {
		return nil, ErrDeviceSeatMissing
	}
	if maxActivations <= 0 {
		return nil, ErrActivationLimitReached
	}

	var count int
	if err := tx.NewRaw(`
		SELECT COUNT(*) FROM device_seats WHERE license_id = ?`,
		act.LicenseID).Scan(ctx, &count); err != nil {
		return nil, err
	}
	if count >= maxActivations {
		return nil, ErrActivationLimitReached
	}

	var maxSeatNo int
	if err := tx.NewRaw(`
		SELECT COALESCE(MAX(seat_no), 0) FROM device_seats WHERE license_id = ?`,
		act.LicenseID).Scan(ctx, &maxSeatNo); err != nil {
		return nil, err
	}

	if err := claimTrialDeviceIn(ctx, tx, act.LicenseID, act.Identifier); err != nil {
		return nil, err
	}

	seatID := newID()
	seat = model.DeviceSeat{}
	if err := tx.NewRaw(`
		INSERT INTO device_seats (
			id, license_id, seat_no, device_identifier, identifier_type,
			device_label, activation_term_minutes, activated_at, valid_until,
			expiry_source, expiry_note, revoked_at, last_verified_at,
			created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, now(), now() + make_interval(mins => ?),
		        ?, '', NULL, NULL, now(), now())
		RETURNING id, license_id, seat_no, device_identifier, identifier_type,
		          device_label, activation_term_minutes, activated_at, valid_until,
		          expiry_source, expiry_note, revoked_at, last_verified_at,
		          created_at, updated_at`,
		seatID, act.LicenseID, maxSeatNo+1, act.Identifier, act.IdentifierType,
		act.Label, licRow.ActivationTermMinutes, licRow.ActivationTermMinutes,
		model.DeviceSeatExpiryAutomatic,
	).Scan(ctx, &seat); err != nil {
		return nil, err
	}

	act.DeviceSeatID = seat.ID
	if _, err := tx.NewInsert().Model(act).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &DeviceSeatActivation{
		Seat:              &seat,
		SeatCreated:       true,
		LicenseValidUntil: licRow.ValidUntil,
	}, nil
}

// VerifyDeviceSeat locks the seat binding, checks its revocation and deadline
// against the database clock, and touches both the seat and activation. It
// returns the seat and the licence-wide deadline read in the same transaction.
func (s *Store) VerifyDeviceSeat(ctx context.Context, licenseID, activationID, seatID, identifier string, graceDays int) (*model.DeviceSeat, *time.Time, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	var licRow struct {
		ValidUntil *time.Time `bun:"valid_until"`
		Now        time.Time  `bun:"now"`
	}
	if err := tx.NewRaw(`
		SELECT valid_until, now() AS now FROM licenses WHERE id = ?`,
		licenseID).Scan(ctx, &licRow); err != nil {
		return nil, nil, err
	}

	var seat model.DeviceSeat
	err = tx.NewRaw(`
		SELECT ds.*
		  FROM device_seats ds
		  JOIN activations a ON a.device_seat_id = ds.id
		 WHERE ds.id = ?
		   AND ds.license_id = ?
		   AND ds.device_identifier = ?
		   AND a.id = ?
		   AND a.license_id = ?
		   AND a.identifier = ?
		 FOR UPDATE OF ds`,
		seatID, licenseID, identifier, activationID, licenseID, identifier).Scan(ctx, &seat)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrDeviceSeatMissing
	}
	if err != nil {
		return nil, nil, err
	}
	if seat.RevokedAt != nil {
		return nil, nil, ErrDeviceSeatRevoked
	}

	deadline := model.DeviceSeatEffectiveDeadline(seat.ValidUntil, licRow.ValidUntil)
	if deviceSeatExpired(licRow.Now, deadline, graceDays) {
		return nil, nil, ErrDeviceSeatExpired
	}

	if _, err := tx.NewRaw(`
		UPDATE device_seats
		   SET last_verified_at = now(), updated_at = now()
		 WHERE id = ?`, seatID).Exec(ctx); err != nil {
		return nil, nil, err
	}
	if _, err := tx.NewRaw(`
		UPDATE activations SET last_verified = now() WHERE id = ?`,
		activationID).Exec(ctx); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	verifiedAt := licRow.Now
	seat.LastVerifiedAt = &verifiedAt
	return &seat, licRow.ValidUntil, nil
}

// CountDeviceSeats is the consumed-slot count for device-seated licences.
func (s *Store) CountDeviceSeats(ctx context.Context, licenseID string) (int, error) {
	var count int
	err := s.DB.NewRaw(`
		SELECT COUNT(*) FROM device_seats WHERE license_id = ?`,
		licenseID).Scan(ctx, &count)
	return count, err
}

// findDeviceSeatIn is used by admin operations that lock one seat row.
func findDeviceSeatIn(ctx context.Context, tx bun.Tx, licenseID, seatID string) (*model.DeviceSeat, error) {
	seat := new(model.DeviceSeat)
	err := tx.NewSelect().Model(seat).
		Where("id = ? AND license_id = ?", seatID, licenseID).
		For("UPDATE").
		Scan(ctx)
	return seat, err
}
