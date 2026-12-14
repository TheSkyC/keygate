package model

import (
	"strings"
	"testing"
	"time"
)

func TestDeviceSeatReferenceIsStableAndDoesNotExposeFingerprint(t *testing.T) {
	identifier := "machine-guid:01234567-89ab-cdef-0123-456789abcdef"
	first := DeviceSeatReference(identifier)
	second := DeviceSeatReference(identifier)

	if first != second {
		t.Fatalf("reference is not stable: %q != %q", first, second)
	}
	if len(first) != 16 {
		t.Fatalf("reference length = %d, want 16", len(first))
	}
	if strings.Contains(first, identifier) {
		t.Fatalf("reference exposes the fingerprint: %q", first)
	}
	if first == DeviceSeatReference(identifier+"-other") {
		t.Fatal("different fingerprints produced the same reference")
	}
}

func TestDeviceSeatEffectiveDeadlineUsesEarlierDeadline(t *testing.T) {
	seatUntil := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	licenseUntil := seatUntil.Add(-time.Hour)

	if got := DeviceSeatEffectiveDeadline(seatUntil, nil); !got.Equal(seatUntil) {
		t.Fatalf("seat deadline = %v, want %v", got, seatUntil)
	}
	if got := DeviceSeatEffectiveDeadline(seatUntil, &licenseUntil); !got.Equal(licenseUntil) {
		t.Fatalf("effective deadline = %v, want earlier licence deadline %v", got, licenseUntil)
	}
}

func TestDeviceSeatStatusAt(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	revokedAt := now.Add(-time.Minute)
	for _, tc := range []struct {
		name string
		seat DeviceSeat
		want string
	}{
		{"active", DeviceSeat{ValidUntil: now.Add(time.Minute)}, DeviceSeatStatusActive},
		{"expired at deadline", DeviceSeat{ValidUntil: now}, DeviceSeatStatusExpired},
		{"revoked wins", DeviceSeat{ValidUntil: now.Add(time.Hour), RevokedAt: &revokedAt}, DeviceSeatStatusRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.seat.StatusAt(now); got != tc.want {
				t.Fatalf("status = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDeviceSeatScopeUsesPlanGrace(t *testing.T) {
	lic := &License{
		ActivationTermScope:   ActivationTermScopeDevice,
		ActivationTermMinutes: 1440,
		Plan:                  &Plan{GraceDays: 2},
	}
	if !lic.UsesDeviceSeats() {
		t.Fatal("device-scoped licence did not report device seats")
	}
	if got := lic.GraceDays(); got != 2 {
		t.Fatalf("device-seat grace = %d, want plan grace 2", got)
	}
}
