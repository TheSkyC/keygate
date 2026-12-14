package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestDeviceSeatAdminListUsageAndFilters(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 3)

	first, err := takeDeviceSeat(s, ctx, lic, "machine-a", 3)
	if err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	second, err := takeDeviceSeat(s, ctx, lic, "machine-b", 3)
	if err != nil {
		t.Fatalf("activate second device: %v", err)
	}
	third, err := takeDeviceSeat(s, ctx, lic, "machine-c", 3)
	if err != nil {
		t.Fatalf("activate third device: %v", err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET valid_until = now() - interval '1 second' WHERE id = ?",
		first.Seat.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("expire first seat: %v", err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET revoked_at = now() WHERE id = ?",
		second.Seat.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("revoke second seat: %v", err)
	}

	all, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list all device seats: %v", err)
	}
	if all.Total != 3 || all.Usage.Consumed != 3 || all.Usage.Active != 1 ||
		all.Usage.Expired != 1 || all.Usage.Revoked != 1 {
		t.Fatalf("all device seat counts = total %d usage %+v", all.Total, all.Usage)
	}
	if len(all.Seats) != 3 || all.Seats[0].ID != first.Seat.ID ||
		all.Seats[1].ID != second.Seat.ID || all.Seats[2].ID != third.Seat.ID {
		t.Fatalf("device seats are not ordered by seat number: %+v", all.Seats)
	}

	active, err := s.ListDeviceSeats(ctx, lic.ID, "active", store.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list active device seats: %v", err)
	}
	if active.Total != 1 || len(active.Seats) != 1 || active.Seats[0].ID != third.Seat.ID {
		t.Fatalf("active filter = total %d seats %+v", active.Total, active.Seats)
	}
	expired, err := s.ListDeviceSeats(ctx, lic.ID, "expired", store.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list expired device seats: %v", err)
	}
	if expired.Total != 1 || len(expired.Seats) != 1 || expired.Seats[0].ID != first.Seat.ID {
		t.Fatalf("expired filter = total %d seats %+v", expired.Total, expired.Seats)
	}
	revoked, err := s.ListDeviceSeats(ctx, lic.ID, "revoked", store.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list revoked device seats: %v", err)
	}
	if revoked.Total != 1 || len(revoked.Seats) != 1 || revoked.Seats[0].ID != second.Seat.ID {
		t.Fatalf("revoked filter = total %d seats %+v", revoked.Total, revoked.Seats)
	}
}

func TestDeviceSeatAdminMutationsKeepSeatCapacity(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 1)

	taken, err := takeDeviceSeat(s, ctx, lic, "machine-a", 1)
	if err != nil {
		t.Fatalf("activate device: %v", err)
	}

	note := "force expired"
	past := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Microsecond)
	change, err := s.SetDeviceSeatValidUntil(ctx, lic.ID, taken.Seat.ID, past, &note)
	if err != nil {
		t.Fatalf("set seat deadline: %v", err)
	}
	if change.After.ExpirySource != model.DeviceSeatExpiryManual ||
		change.After.ExpiryNote != note || !change.After.ValidUntil.Equal(past) {
		t.Fatalf("manual deadline change = %+v", change.After)
	}
	if !change.Changed {
		t.Fatal("deadline change was not marked changed")
	}

	extendNote := "one hour extension"
	extended, err := s.ExtendDeviceSeat(ctx, lic.ID, taken.Seat.ID, 60, &extendNote)
	if err != nil {
		t.Fatalf("extend expired seat: %v", err)
	}
	wantDeadline := extended.Now.Add(time.Hour)
	if !extended.After.ValidUntil.Equal(wantDeadline) {
		t.Fatalf("expired seat extension = %v, want %v", extended.After.ValidUntil, wantDeadline)
	}
	if !extended.After.ValidUntil.After(extended.Now) {
		t.Fatalf("extended seat is still expired: %v <= %v", extended.After.ValidUntil, extended.Now)
	}

	activeExtension, err := s.ExtendDeviceSeat(ctx, lic.ID, taken.Seat.ID, 30, nil)
	if err != nil {
		t.Fatalf("extend active seat: %v", err)
	}
	wantActiveDeadline := extended.After.ValidUntil.Add(30 * time.Minute)
	if !activeExtension.After.ValidUntil.Equal(wantActiveDeadline) {
		t.Fatalf("active seat extension = %v, want %v", activeExtension.After.ValidUntil, wantActiveDeadline)
	}
	if activeExtension.After.ExpiryNote != extendNote {
		t.Fatalf("extension without note changed note to %q, want %q", activeExtension.After.ExpiryNote, extendNote)
	}

	revoked, err := s.RevokeDeviceSeat(ctx, lic.ID, taken.Seat.ID)
	if err != nil {
		t.Fatalf("revoke seat: %v", err)
	}
	if !revoked.Changed || revoked.After.RevokedAt == nil {
		t.Fatalf("revoke = changed %v after %+v", revoked.Changed, revoked.After)
	}
	revokedAt := *revoked.After.RevokedAt
	again, err := s.RevokeDeviceSeat(ctx, lic.ID, taken.Seat.ID)
	if err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
	if again.Changed || again.After.RevokedAt == nil || !again.After.RevokedAt.Equal(revokedAt) {
		t.Fatalf("repeat revoke changed timestamp: %+v", again)
	}

	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET valid_until = now() - interval '1 minute' WHERE id = ?",
		taken.Seat.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("expire seat before restore: %v", err)
	}
	restored, err := s.RestoreDeviceSeat(ctx, lic.ID, taken.Seat.ID)
	if err != nil {
		t.Fatalf("restore seat: %v", err)
	}
	if !restored.Changed || restored.After.RevokedAt != nil {
		t.Fatalf("restore = changed %v after %+v", restored.Changed, restored.After)
	}

	usage, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list seats after restore: %v", err)
	}
	if usage.Usage.Consumed != 1 || usage.Usage.Expired != 1 || usage.Usage.Active != 0 {
		t.Fatalf("usage after restore = %+v, want one consumed and expired seat", usage.Usage)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count seats: %v", err)
	}
	if count != 1 {
		t.Fatalf("seat count = %d, want 1; expired and revoked seats must remain consumed", count)
	}
}

func TestDeviceSeatAdminRejectsOtherLicenseAndInvalidExtension(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, licA := deviceSeatFixture(t, s, ctx, 1)
	_, licB := deviceSeatFixture(t, s, ctx, 1)

	taken, err := takeDeviceSeat(s, ctx, licA, "machine-a", 1)
	if err != nil {
		t.Fatalf("activate device: %v", err)
	}
	if _, err := s.SetDeviceSeatValidUntil(ctx, licB.ID, taken.Seat.ID, time.Now(), nil); !errors.Is(err, store.ErrDeviceSeatNotFound) {
		t.Fatalf("change through another license = %v, want ErrDeviceSeatNotFound", err)
	}
	if _, err := s.ExtendDeviceSeat(ctx, licA.ID, taken.Seat.ID, 0, nil); !errors.Is(err, store.ErrDeviceSeatInvalidExtension) {
		t.Fatalf("zero extension = %v, want ErrDeviceSeatInvalidExtension", err)
	}
	if _, err := s.ExtendDeviceSeat(ctx, licA.ID, taken.Seat.ID, store.MaxDeviceSeatExtensionMinutes+1, nil); !errors.Is(err, store.ErrDeviceSeatInvalidExtension) {
		t.Fatalf("oversized extension = %v, want ErrDeviceSeatInvalidExtension", err)
	}
}
