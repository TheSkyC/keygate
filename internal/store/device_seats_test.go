package store_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func deviceSeatFixture(t *testing.T, s *store.Store, ctx context.Context, maxActivations int) (*model.Plan, *model.License) {
	t.Helper()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	product := &model.Product{
		Name: "Device Seat", Slug: "device-seat-" + suffix, Type: "desktop",
	}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Device Seat", Slug: "device-seat-plan-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: maxActivations,
		ActivationTermMinutes: 24 * 60, ActivationTermDays: 1,
		ActivationTermScope: model.ActivationTermScopeDevice,
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "device-seat-" + suffix + "@example.com",
		LicenseKey: "DEV-SEAT-" + suffix, Status: model.StatusActive,
	}
	if err := s.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		t.Fatalf("create license: %v", err)
	}
	return plan, lic
}

func takeDeviceSeat(s *store.Store, ctx context.Context, lic *model.License, identifier string, max int) (*store.DeviceSeatActivation, error) {
	return s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: identifier, IdentifierType: "device",
	}, max, lic.LicenseKey, 0)
}

func TestDeviceSeatActivationCreatesIndependentSeats(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 3)

	before, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read unactivated license: %v", err)
	}
	if before.ActivatedAt != nil || before.ValidUntil != nil {
		t.Fatalf("unactivated licence has activated_at=%v valid_until=%v", before.ActivatedAt, before.ValidUntil)
	}

	first, err := takeDeviceSeat(s, ctx, lic, "machine-a", 3)
	if err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	if !first.SeatCreated || first.AlreadyActivated {
		t.Fatalf("first activation outcome = %+v, want a new seat", first)
	}
	if first.Seat.SeatNo != 1 {
		t.Fatalf("first seat number = %d, want 1", first.Seat.SeatNo)
	}
	if got := first.Seat.ValidUntil.Sub(first.Seat.ActivatedAt); got != 24*time.Hour {
		t.Fatalf("first seat term = %v, want 24h", got)
	}

	time.Sleep(20 * time.Millisecond)
	second, err := takeDeviceSeat(s, ctx, lic, "machine-b", 3)
	if err != nil {
		t.Fatalf("activate second device: %v", err)
	}
	if second.Seat.SeatNo != 2 {
		t.Fatalf("second seat number = %d, want 2", second.Seat.SeatNo)
	}
	if !second.Seat.ValidUntil.After(first.Seat.ValidUntil) {
		t.Fatalf("second seat deadline %v did not follow first deadline %v", second.Seat.ValidUntil, first.Seat.ValidUntil)
	}

	time.Sleep(20 * time.Millisecond)
	repeat, err := takeDeviceSeat(s, ctx, lic, "machine-a", 3)
	if err != nil {
		t.Fatalf("repeat first device: %v", err)
	}
	if !repeat.AlreadyActivated || repeat.SeatCreated {
		t.Fatalf("repeat outcome = %+v, want an existing seat", repeat)
	}
	if repeat.Seat.ID != first.Seat.ID {
		t.Fatalf("repeat seat = %s, want %s", repeat.Seat.ID, first.Seat.ID)
	}
	if !repeat.Seat.ActivatedAt.Equal(first.Seat.ActivatedAt) || !repeat.Seat.ValidUntil.Equal(first.Seat.ValidUntil) {
		t.Fatalf("repeat reset the seat term: before=%v..%v after=%v..%v",
			first.Seat.ActivatedAt, first.Seat.ValidUntil, repeat.Seat.ActivatedAt, repeat.Seat.ValidUntil)
	}

	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != 2 {
		t.Fatalf("device seats = %d, want 2", count)
	}
	fresh, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read licence after activations: %v", err)
	}
	if fresh.ActivatedAt != nil || fresh.ValidUntil != nil {
		t.Fatalf("device activation wrote licence-level timing: activated_at=%v valid_until=%v", fresh.ActivatedAt, fresh.ValidUntil)
	}
}

func TestDeviceSeatDeactivateReactivationKeepsSeatAndDeadline(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 1)

	first, err := takeDeviceSeat(s, ctx, lic, "machine-a", 1)
	if err != nil {
		t.Fatalf("first activation: %v", err)
	}
	act, err := s.FindActivation(ctx, lic.ID, "machine-a")
	if err != nil {
		t.Fatalf("find activation: %v", err)
	}
	if err := s.DeleteActivation(ctx, act.ID); err != nil {
		t.Fatalf("deactivate device: %v", err)
	}

	time.Sleep(20 * time.Millisecond)
	again, err := takeDeviceSeat(s, ctx, lic, "machine-a", 1)
	if err != nil {
		t.Fatalf("reactivate device: %v", err)
	}
	if again.SeatCreated || again.AlreadyActivated {
		t.Fatalf("reactivation outcome = %+v, want to restore the existing seat", again)
	}
	if again.Seat.ID != first.Seat.ID {
		t.Fatalf("reactivated seat = %s, want %s", again.Seat.ID, first.Seat.ID)
	}
	if !again.Seat.ActivatedAt.Equal(first.Seat.ActivatedAt) || !again.Seat.ValidUntil.Equal(first.Seat.ValidUntil) {
		t.Fatalf("reactivation reset the seat term: before=%v..%v after=%v..%v",
			first.Seat.ActivatedAt, first.Seat.ValidUntil, again.Seat.ActivatedAt, again.Seat.ValidUntil)
	}
}

func TestDeviceSeatExpiredAndRevokedRowsConsumeCapacity(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 2)

	first, err := takeDeviceSeat(s, ctx, lic, "machine-a", 2)
	if err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	second, err := takeDeviceSeat(s, ctx, lic, "machine-b", 2)
	if err != nil {
		t.Fatalf("activate second device: %v", err)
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

	if _, err := takeDeviceSeat(s, ctx, lic, "machine-a", 2); !errors.Is(err, store.ErrDeviceSeatExpired) {
		t.Fatalf("expired seat activation = %v, want ErrDeviceSeatExpired", err)
	}
	if _, err := takeDeviceSeat(s, ctx, lic, "machine-b", 2); !errors.Is(err, store.ErrDeviceSeatRevoked) {
		t.Fatalf("revoked seat activation = %v, want ErrDeviceSeatRevoked", err)
	}
	if _, err := takeDeviceSeat(s, ctx, lic, "machine-c", 2); !errors.Is(err, store.ErrActivationLimitReached) {
		t.Fatalf("third device activation = %v, want ErrActivationLimitReached", err)
	}

	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count seats: %v", err)
	}
	if count != 2 {
		t.Fatalf("device seats = %d, want 2", count)
	}
}

func TestDeviceSeatActivationRejectsNonDeviceIdentifier(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 1)

	_, err := s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "someone@example.com", IdentifierType: "user",
	}, 1, lic.LicenseKey, 0)
	if !errors.Is(err, store.ErrDeviceFingerprintRequired) {
		t.Fatalf("user identifier activation = %v, want ErrDeviceFingerprintRequired", err)
	}
}

func TestDeviceSeatConcurrentSameDeviceCreatesOneSeat(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 1)

	const attempts = 12
	start := make(chan struct{})
	results := make(chan *store.DeviceSeatActivation, attempts)
	errs := make(chan error, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			outcome, err := takeDeviceSeat(s, ctx, lic, "same-machine", 1)
			if err != nil {
				errs <- err
				return
			}
			results <- outcome
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent activation failed: %v", err)
	}
	var seatID string
	for result := range results {
		if seatID == "" {
			seatID = result.Seat.ID
		}
		if result.Seat.ID != seatID {
			t.Fatalf("concurrent activation returned seat %s, want %s", result.Seat.ID, seatID)
		}
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != 1 {
		t.Fatalf("same device created %d seats, want 1", count)
	}
	activations, err := s.CountActivations(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count activations: %v", err)
	}
	if activations != 1 {
		t.Fatalf("same device created %d activations, want 1", activations)
	}
}

func TestDeviceSeatConcurrentDevicesRespectCapacity(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	const max, contenders = 3, 12
	_, lic := deviceSeatFixture(t, s, ctx, max)

	var wg sync.WaitGroup
	granted := make(chan bool, contenders)
	for i := range contenders {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := takeDeviceSeat(s, ctx, lic, fmt.Sprintf("machine-%02d", n), max)
			granted <- err == nil
		}(i)
	}
	wg.Wait()
	close(granted)

	ok := 0
	for success := range granted {
		if success {
			ok++
		}
	}
	if ok != max {
		t.Fatalf("%d of %d devices activated, want exactly %d", ok, contenders, max)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != max {
		t.Fatalf("device seats = %d, want %d", count, max)
	}
}

func TestDeviceSeatConcurrentFinalSlotDoesNotOversubscribe(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	const max = 100
	_, lic := deviceSeatFixture(t, s, ctx, max)

	for i := range max - 1 {
		if _, err := takeDeviceSeat(s, ctx, lic, fmt.Sprintf("machine-%03d", i), max); err != nil {
			t.Fatalf("activate device %d: %v", i+1, err)
		}
	}

	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, identifier := range []string{"machine-099", "machine-100"} {
		go func(identifier string) {
			<-start
			_, err := takeDeviceSeat(s, ctx, lic, identifier, max)
			errs <- err
		}(identifier)
	}
	close(start)

	granted := 0
	limited := 0
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			granted++
		case errors.Is(err, store.ErrActivationLimitReached):
			limited++
		default:
			t.Fatalf("concurrent final-slot activation = %v", err)
		}
	}
	if granted != 1 || limited != 1 {
		t.Fatalf("final-slot results: %d granted, %d limited; want 1 and 1", granted, limited)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != max {
		t.Fatalf("device seats = %d, want exactly %d", count, max)
	}
}

func TestDeviceSeatExactlyOneHundredDevices(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 100)

	for i := range 100 {
		if _, err := takeDeviceSeat(s, ctx, lic, fmt.Sprintf("machine-%03d", i), 100); err != nil {
			t.Fatalf("activate device %d: %v", i+1, err)
		}
	}
	if _, err := takeDeviceSeat(s, ctx, lic, "machine-100", 100); !errors.Is(err, store.ErrActivationLimitReached) {
		t.Fatalf("101st device activation = %v, want ErrActivationLimitReached", err)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != 100 {
		t.Fatalf("device seats = %d, want 100", count)
	}
}
