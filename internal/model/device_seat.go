package model

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// DeviceSeatReference is the non-reversible reference shown to admins in
// place of a device fingerprint.
func DeviceSeatReference(identifier string) string {
	sum := sha256.Sum256([]byte("keygate-device-seat:" + identifier))
	return hex.EncodeToString(sum[:8])
}

// DeviceSeatEffectiveDeadline is the earlier of the seat's own deadline and
// an optional licence-wide deadline.
func DeviceSeatEffectiveDeadline(seatValidUntil time.Time, licenseValidUntil *time.Time) time.Time {
	if licenseValidUntil != nil && licenseValidUntil.Before(seatValidUntil) {
		return *licenseValidUntil
	}
	return seatValidUntil
}

// StatusAt derives the display status without storing a second source of
// truth in the database.
func (s *DeviceSeat) StatusAt(now time.Time) string {
	if s == nil {
		return ""
	}
	if s.RevokedAt != nil {
		return DeviceSeatStatusRevoked
	}
	if !now.Before(s.ValidUntil) {
		return DeviceSeatStatusExpired
	}
	return DeviceSeatStatusActive
}

// UsesDeviceSeats reports whether this licence starts an independent term
// for every device seat.
func (l *License) UsesDeviceSeats() bool {
	return l != nil && l.ActivationTermScope == ActivationTermScopeDevice
}
