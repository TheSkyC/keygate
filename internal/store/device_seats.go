package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/ippolicy"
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
	// ErrDeviceSeatNotFound means the admin named a seat that does not
	// belong to the named license.
	ErrDeviceSeatNotFound = errors.New("device seat not found")
	// ErrDeviceSeatInvalidExtension means an admin asked for a non-positive
	// or otherwise unsafe extension.
	ErrDeviceSeatInvalidExtension = errors.New("invalid device seat extension")
	// ErrDeviceSeatIPLimit means this license already has a live seat
	// claimed from the same client IP.
	ErrDeviceSeatIPLimit = errors.New("device seat IP limit reached")
	// ErrDeviceSeatIPUnavailable means the seat IP policy is enabled but
	// the request carried no valid client IP to compare.
	ErrDeviceSeatIPUnavailable = errors.New("device seat client IP unavailable")
)

// MaxDeviceSeatExtensionMinutes bounds one admin extension to ten years.
const MaxDeviceSeatExtensionMinutes = 10 * 365 * 24 * 60

// DeviceSeatUsage counts every seat a licence has consumed. Expired and
// revoked seats are deliberately included: seats are never recycled.
type DeviceSeatUsage struct {
	Consumed int `bun:"consumed" json:"consumed"`
	Active   int `bun:"active" json:"active"`
	Expired  int `bun:"expired" json:"expired"`
	Revoked  int `bun:"revoked" json:"revoked"`
}

// DeviceSeatList is a page of device seats plus the usage counts and the
// database clock used to derive their current status.
type DeviceSeatList struct {
	Seats             []*model.DeviceSeat
	Total             int
	Usage             DeviceSeatUsage
	Now               time.Time
	LicenseValidUntil *time.Time
}

// DeviceSeatChange records the before and after state of an admin change.
// The handlers use the before rows for audit without a second read.
type DeviceSeatChange struct {
	Before            *model.DeviceSeat
	After             *model.DeviceSeat
	Now               time.Time
	LicenseValidUntil *time.Time
	Changed           bool
}

// DeviceSeatActivation is the result of taking or restoring a device seat.
type DeviceSeatActivation struct {
	Seat              *model.DeviceSeat
	AlreadyActivated  bool
	SeatCreated       bool
	MovedToMember     bool
	IPChanged         bool
	LicenseValidUntil *time.Time
}

func deviceSeatExpired(now, deadline time.Time, graceDays int) bool {
	if graceDays > 0 {
		deadline = deadline.Add(time.Duration(graceDays) * 24 * time.Hour)
	}
	return !now.Before(deadline)
}

// touchDeviceSeatIPIn records the latest address that successfully used
// a seat without touching its immutable claim_ip or its expiry timing.
func (s *Store) touchDeviceSeatIPIn(ctx context.Context, db bun.IDB, seatID, ip string) error {
	normalized, ok := ippolicy.Normalize(ip)
	if !ok {
		return nil
	}
	_, err := db.NewRaw(`
		UPDATE device_seats
		   SET last_ip = ?, last_seen_at = now(), updated_at = now()
		 WHERE id = ?`, normalized, seatID).Exec(ctx)
	return err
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
	act.IPAddress, _ = ippolicy.Normalize(act.IPAddress)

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
		ActivationTermScope      string     `bun:"activation_term_scope"`
		ActivationTermMinutes    int        `bun:"activation_term_minutes"`
		ValidUntil               *time.Time `bun:"valid_until"`
		DeviceSeatIPLimitEnabled bool       `bun:"device_seat_ip_limit_enabled"`
	}
	if err := tx.NewRaw(`
		SELECT activation_term_scope, activation_term_minutes, valid_until,
		       device_seat_ip_limit_enabled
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
		previousIP := seat.LastIP
		ipChanged := act.IPAddress != "" && act.IPAddress != previousIP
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
					       last_ip = CASE WHEN ? <> '' THEN ? ELSE last_ip END,
					       last_seen_at = CASE WHEN ? <> '' THEN now() ELSE last_seen_at END,
					       label = CASE WHEN ? <> '' THEN ? ELSE label END
					 WHERE id = ?`,
					act.SeatID, seat.ID, act.IPAddress, act.IPAddress, act.IPAddress,
					act.Label, act.Label, act.ID).Exec(ctx); err != nil {
					return nil, err
				}
			} else {
				if _, err := tx.NewRaw(`
					UPDATE activations
					   SET device_seat_id = ?, last_verified = now(),
					       last_ip = CASE WHEN ? <> '' THEN ? ELSE last_ip END,
					       last_seen_at = CASE WHEN ? <> '' THEN now() ELSE last_seen_at END,
					       label = CASE WHEN ? <> '' THEN ? ELSE label END
					 WHERE id = ?`,
					seat.ID, act.IPAddress, act.IPAddress, act.IPAddress,
					act.Label, act.Label, act.ID).Exec(ctx); err != nil {
					return nil, err
				}
			}
			if err := s.touchDeviceSeatIPIn(ctx, tx, seat.ID, act.IPAddress); err != nil {
				return nil, err
			}
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			if act.IPAddress != "" {
				seat.LastIP = act.IPAddress
				seat.LastSeenAt = &now
			}
			return &DeviceSeatActivation{
				Seat:              &seat,
				AlreadyActivated:  true,
				MovedToMember:     moved,
				IPChanged:         ipChanged,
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
		if err := s.updateActivationIPIn(ctx, tx, act.ID, act.IPAddress); err != nil {
			return nil, err
		}
		if err := s.touchDeviceSeatIPIn(ctx, tx, seat.ID, act.IPAddress); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		if act.IPAddress != "" {
			seat.LastIP = act.IPAddress
			seat.LastSeenAt = &now
		}
		return &DeviceSeatActivation{
			Seat:              &seat,
			IPChanged:         ipChanged,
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

	// The license row lock above serialises this check with every other
	// new-seat claim on the same license. Existing seats (including the
	// repeat-activation path above) deliberately do not pass through it:
	// the switch only constrains who may claim a new seat.
	if licRow.DeviceSeatIPLimitEnabled {
		ip, ok := ippolicy.Normalize(act.IPAddress)
		if !ok {
			return nil, ErrDeviceSeatIPUnavailable
		}
		var conflict bool
		if err := tx.NewRaw(`
			SELECT EXISTS (
				SELECT 1 FROM device_seats
				 WHERE license_id = ?
				   AND revoked_at IS NULL
				   AND claim_ip = ?
			)`, act.LicenseID, ip).Scan(ctx, &conflict); err != nil {
			return nil, err
		}
		if conflict {
			return nil, ErrDeviceSeatIPLimit
		}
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
			device_label, claim_ip, last_ip, last_seen_at,
			activation_term_minutes, activated_at, valid_until,
			expiry_source, expiry_note, revoked_at, last_verified_at,
			created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? <> '' THEN now() ELSE NULL END,
		        ?, now(), now() + make_interval(mins => ?),
		        ?, '', NULL, NULL, now(), now())
		RETURNING id, license_id, seat_no, device_identifier, identifier_type,
		          device_label, claim_ip, last_ip, last_seen_at,
		          activation_term_minutes, activated_at, valid_until,
		          expiry_source, expiry_note, revoked_at, last_verified_at,
		          created_at, updated_at`,
		seatID, act.LicenseID, maxSeatNo+1, act.Identifier, act.IdentifierType,
		act.Label, act.IPAddress, act.IPAddress, act.IPAddress,
		licRow.ActivationTermMinutes, licRow.ActivationTermMinutes,
		model.DeviceSeatExpiryAutomatic,
	).Scan(ctx, &seat); err != nil {
		return nil, err
	}

	act.DeviceSeatID = seat.ID
	if _, err := tx.NewInsert().Model(act).Exec(ctx); err != nil {
		return nil, err
	}
	if err := s.updateActivationIPIn(ctx, tx, act.ID, act.IPAddress); err != nil {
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
func (s *Store) VerifyDeviceSeat(ctx context.Context, licenseID, activationID, seatID, identifier, ip string, graceDays int) (*model.DeviceSeat, *time.Time, error) {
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

	normalizedIP, ipOK := ippolicy.Normalize(ip)
	if _, err := tx.NewRaw(`
		UPDATE device_seats
		   SET last_verified_at = now(),
		       last_ip = CASE WHEN ? <> '' THEN ? ELSE last_ip END,
		       last_seen_at = CASE WHEN ? <> '' THEN now() ELSE last_seen_at END,
		       updated_at = now()
		 WHERE id = ?`, normalizedIP, normalizedIP, normalizedIP, seatID).Exec(ctx); err != nil {
		return nil, nil, err
	}
	if _, err := tx.NewRaw(`
		UPDATE activations
		   SET last_verified = now(),
		       last_ip = CASE WHEN ? <> '' THEN ? ELSE last_ip END,
		       last_seen_at = CASE WHEN ? <> '' THEN now() ELSE last_seen_at END
		 WHERE id = ?`, normalizedIP, normalizedIP, normalizedIP, activationID).Exec(ctx); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	verifiedAt := licRow.Now
	seat.LastVerifiedAt = &verifiedAt
	if ipOK {
		seat.LastIP = normalizedIP
		seat.LastSeenAt = &verifiedAt
	}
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

// ListDeviceSeats returns seats ordered by their stable seat number. Status
// filtering uses the effective deadline: the earlier of the seat deadline and
// an optional licence-wide deadline.
func (s *Store) ListDeviceSeats(ctx context.Context, licenseID, status string, page Page) (*DeviceSeatList, error) {
	now, licenseValidUntil, err := deviceSeatClockIn(ctx, s.DB, licenseID)
	if err != nil {
		return nil, err
	}

	baseWhere := `ds.license_id = ?`
	args := []any{licenseID}
	switch status {
	case "", "all":
	case "active":
		baseWhere += ` AND ds.revoked_at IS NULL
			AND LEAST(ds.valid_until, COALESCE(l.valid_until, ds.valid_until)) > ?`
		args = append(args, now)
	case "expired":
		baseWhere += ` AND ds.revoked_at IS NULL
			AND LEAST(ds.valid_until, COALESCE(l.valid_until, ds.valid_until)) <= ?`
		args = append(args, now)
	case "revoked":
		baseWhere += ` AND ds.revoked_at IS NOT NULL`
	default:
		return nil, errors.New("invalid device seat status")
	}

	var out DeviceSeatList
	out.Now = now
	out.LicenseValidUntil = licenseValidUntil

	if err := s.DB.NewRaw(`
		SELECT COUNT(*)
		  FROM device_seats ds
		  JOIN licenses l ON l.id = ds.license_id
		 WHERE `+baseWhere, args...).Scan(ctx, &out.Total); err != nil {
		return nil, err
	}

	if err := s.DB.NewRaw(`
		SELECT
			COUNT(*) AS consumed,
			COUNT(*) FILTER (
				WHERE ds.revoked_at IS NULL
				  AND LEAST(ds.valid_until, COALESCE(l.valid_until, ds.valid_until)) > ?
			) AS active,
			COUNT(*) FILTER (
				WHERE ds.revoked_at IS NULL
				  AND LEAST(ds.valid_until, COALESCE(l.valid_until, ds.valid_until)) <= ?
			) AS expired,
			COUNT(*) FILTER (WHERE ds.revoked_at IS NOT NULL) AS revoked
		  FROM device_seats ds
		  JOIN licenses l ON l.id = ds.license_id
		 WHERE ds.license_id = ?`,
		now, now, licenseID).Scan(ctx, &out.Usage); err != nil {
		return nil, err
	}

	listArgs := append(append([]any{}, args...), page.Limit, page.Offset)
	if err := s.DB.NewRaw(`
		SELECT ds.*
		  FROM device_seats ds
		  JOIN licenses l ON l.id = ds.license_id
		 WHERE `+baseWhere+`
		 ORDER BY ds.seat_no ASC
		 LIMIT ? OFFSET ?`, listArgs...).Scan(ctx, &out.Seats); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetDeviceSeatValidUntil moves one seat to an absolute deadline. The seat
// row is locked so two admin writes cannot overwrite each other's audit
// baseline or race with restore/revoke.
func (s *Store) SetDeviceSeatValidUntil(ctx context.Context, licenseID, seatID string, validUntil time.Time, note *string) (*DeviceSeatChange, error) {
	var out *DeviceSeatChange
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		now, licenseValidUntil, err := deviceSeatClockIn(ctx, tx, licenseID)
		if err != nil {
			return err
		}
		seat, err := findDeviceSeatIn(ctx, tx, licenseID, seatID)
		if err != nil {
			return err
		}
		before := *seat

		var after model.DeviceSeat
		if note != nil {
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET valid_until = ?, expiry_source = ?,
				       expiry_note = ?, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`,
				validUntil.UTC(), model.DeviceSeatExpiryManual, *note, now, seatID, licenseID).Scan(ctx, &after)
		} else {
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET valid_until = ?, expiry_source = ?, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`,
				validUntil.UTC(), model.DeviceSeatExpiryManual, now, seatID, licenseID).Scan(ctx, &after)
		}
		if err != nil {
			return err
		}
		out = &DeviceSeatChange{
			Before:            &before,
			After:             &after,
			Now:               now,
			LicenseValidUntil: licenseValidUntil,
			Changed:           true,
		}
		return nil
	})
	return out, err
}

// ExtendDeviceSeat adds minutes from max(now, current deadline), so extending
// an expired seat makes it usable again while extending an active seat keeps
// its remaining time.
func (s *Store) ExtendDeviceSeat(ctx context.Context, licenseID, seatID string, minutes int, note *string) (*DeviceSeatChange, error) {
	if minutes <= 0 || minutes > MaxDeviceSeatExtensionMinutes {
		return nil, ErrDeviceSeatInvalidExtension
	}
	var out *DeviceSeatChange
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		now, licenseValidUntil, err := deviceSeatClockIn(ctx, tx, licenseID)
		if err != nil {
			return err
		}
		seat, err := findDeviceSeatIn(ctx, tx, licenseID, seatID)
		if err != nil {
			return err
		}
		before := *seat
		base := now
		if seat.ValidUntil.After(now) {
			base = seat.ValidUntil
		}
		validUntil := base.Add(time.Duration(minutes) * time.Minute)

		var after model.DeviceSeat
		if note != nil {
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET valid_until = ?, expiry_source = ?,
				       expiry_note = ?, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`,
				validUntil, model.DeviceSeatExpiryManual, *note, now, seatID, licenseID).Scan(ctx, &after)
		} else {
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET valid_until = ?, expiry_source = ?, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`,
				validUntil, model.DeviceSeatExpiryManual, now, seatID, licenseID).Scan(ctx, &after)
		}
		if err != nil {
			return err
		}
		out = &DeviceSeatChange{
			Before:            &before,
			After:             &after,
			Now:               now,
			LicenseValidUntil: licenseValidUntil,
			Changed:           true,
		}
		return nil
	})
	return out, err
}

// RevokeDeviceSeat marks a seat unusable immediately. Repeating the operation
// is idempotent and preserves the original revocation timestamp.
func (s *Store) RevokeDeviceSeat(ctx context.Context, licenseID, seatID string) (*DeviceSeatChange, error) {
	return s.mutateDeviceSeatRevocation(ctx, licenseID, seatID, true)
}

// RestoreDeviceSeat lifts a revocation without extending the deadline. A seat
// whose deadline already passed remains expired until an admin extends it.
func (s *Store) RestoreDeviceSeat(ctx context.Context, licenseID, seatID string) (*DeviceSeatChange, error) {
	return s.mutateDeviceSeatRevocation(ctx, licenseID, seatID, false)
}

func (s *Store) mutateDeviceSeatRevocation(ctx context.Context, licenseID, seatID string, revoke bool) (*DeviceSeatChange, error) {
	var out *DeviceSeatChange
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		// Restore decides whether this seat's claim IP is free. Use the
		// same license lock as new-seat claims so the check and update
		// cannot race a concurrent claim.
		if err := lockLicenseRowIn(ctx, tx, licenseID); err != nil {
			return err
		}
		now, licenseValidUntil, err := deviceSeatClockIn(ctx, tx, licenseID)
		if err != nil {
			return err
		}
		seat, err := findDeviceSeatIn(ctx, tx, licenseID, seatID)
		if err != nil {
			return err
		}
		before := *seat
		already := seat.RevokedAt != nil
		if (revoke && already) || (!revoke && !already) {
			out = &DeviceSeatChange{
				Before:            &before,
				After:             seat,
				Now:               now,
				LicenseValidUntil: licenseValidUntil,
			}
			return nil
		}

		var after model.DeviceSeat
		if revoke {
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET revoked_at = ?, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`, now, now, seatID, licenseID).Scan(ctx, &after)
		} else {
			var ipLimitEnabled bool
			if err := tx.NewRaw(`
				SELECT device_seat_ip_limit_enabled FROM licenses WHERE id = ?`,
				licenseID).Scan(ctx, &ipLimitEnabled); err != nil {
				return err
			}
			if ipLimitEnabled {
				if claimIP, ok := ippolicy.Normalize(seat.ClaimIP); ok {
					var conflict bool
					if err := tx.NewRaw(`
						SELECT EXISTS (
							SELECT 1 FROM device_seats
							 WHERE license_id = ?
							   AND id <> ?
							   AND revoked_at IS NULL
							   AND claim_ip = ?
						)`, licenseID, seatID, claimIP).Scan(ctx, &conflict); err != nil {
						return err
					}
					if conflict {
						return ErrDeviceSeatIPLimit
					}
				}
			}
			err = tx.NewRaw(`
				UPDATE device_seats
				   SET revoked_at = NULL, updated_at = ?
				 WHERE id = ? AND license_id = ?
				RETURNING *`, now, seatID, licenseID).Scan(ctx, &after)
		}
		if err != nil {
			return err
		}
		out = &DeviceSeatChange{
			Before:            &before,
			After:             &after,
			Now:               now,
			LicenseValidUntil: licenseValidUntil,
			Changed:           true,
		}
		return nil
	})
	return out, err
}

func deviceSeatClockIn(ctx context.Context, db bun.IDB, licenseID string) (time.Time, *time.Time, error) {
	var row struct {
		Now        time.Time  `bun:"now"`
		ValidUntil *time.Time `bun:"valid_until"`
	}
	err := db.NewRaw(`SELECT now() AS now, valid_until FROM licenses WHERE id = ?`, licenseID).Scan(ctx, &row)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil, ErrLicenseNotFound
	}
	if err != nil {
		return time.Time{}, nil, err
	}
	return row.Now, row.ValidUntil, nil
}

// findDeviceSeatIn locks one seat row for an admin mutation. A seat belonging
// to another licence is reported as absent rather than leaked.
func findDeviceSeatIn(ctx context.Context, tx bun.Tx, licenseID, seatID string) (*model.DeviceSeat, error) {
	seat := new(model.DeviceSeat)
	err := tx.NewSelect().Model(seat).
		Where("id = ? AND license_id = ?", seatID, licenseID).
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceSeatNotFound
	}
	return seat, err
}
