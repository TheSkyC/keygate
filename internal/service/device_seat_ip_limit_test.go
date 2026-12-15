package service

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func setDeviceSeatIPLimit(t *testing.T, s *store.Store, lic *model.License, enabled bool) {
	t.Helper()
	if _, err := s.UpdateLicenseIPPolicy(context.Background(), lic.ID, nil, &enabled); err != nil {
		t.Fatalf("set device seat IP limit %v: %v", enabled, err)
	}
}

func TestDeviceSeatIPLimitPolicyAndRestore(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 6)
	svc, _ := newDeviceSeatService(t, s)
	setDeviceSeatIPLimit(t, s, lic, true)

	const x, y, z = "203.0.113.50", "203.0.113.51", "203.0.113.52"
	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-a", IdentifierType: "device",
		IPAddress: x, PeerIP: "198.51.100.1:1111",
	})
	if err != nil {
		t.Fatalf("first seat on X: %v", err)
	}
	_, err = svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-b", IdentifierType: "device",
		IPAddress: x,
	})
	requireAppCode(t, err, 409, "DEVICE_SEAT_IP_LIMIT")

	// Repeating an existing activation does not create a new seat and is
	// never blocked by the single-IP switch.
	repeat, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-a", IdentifierType: "device",
		IPAddress: y,
	})
	if err != nil || repeat.Status != "already_activated" {
		t.Fatalf("repeat activation from another IP = %+v, %v", repeat, err)
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-c", IdentifierType: "device",
		IPAddress: y,
	}); err != nil {
		t.Fatalf("new seat on Y (first seat's last_ip, not claim_ip): %v", err)
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-d", IdentifierType: "device",
		IPAddress: z,
	}); err != nil {
		t.Fatalf("new seat on Z: %v", err)
	}

	// A revoked seat releases its IP, so a new seat may claim X.
	if _, err := s.RevokeDeviceSeat(ctx, lic.ID, first.DeviceSeatID); err != nil {
		t.Fatalf("revoke first seat: %v", err)
	}
	replacement, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-b", IdentifierType: "device",
		IPAddress: x,
	})
	if err != nil {
		t.Fatalf("claim released IP: %v", err)
	}
	_ = replacement

	// An expired, non-revoked seat still occupies its claim IP.
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE device_seats SET valid_until = now() - interval '1 hour'
		 WHERE license_id = ? AND claim_ip = ? AND revoked_at IS NULL`,
		lic.ID, z); err != nil {
		t.Fatalf("expire Z seat: %v", err)
	}
	_, err = svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "limit-e", IdentifierType: "device",
		IPAddress: z,
	})
	requireAppCode(t, err, 409, "DEVICE_SEAT_IP_LIMIT")

	// Restoring the first seat must fail while the replacement holds X.
	_, err = s.RestoreDeviceSeat(ctx, lic.ID, first.DeviceSeatID)
	if !errors.Is(err, store.ErrDeviceSeatIPLimit) {
		t.Fatalf("restore conflicting seat = %v, want ErrDeviceSeatIPLimit", err)
	}
	setDeviceSeatIPLimit(t, s, lic, false)
	if _, err := s.RestoreDeviceSeat(ctx, lic.ID, first.DeviceSeatID); err != nil {
		t.Fatalf("restore after disabling the limit: %v", err)
	}

	events, total, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{
		IPAddress: x, Outcome: model.IPOutcomeBlocked,
	}, 0, 20)
	if err != nil || total != 1 || len(events) != 1 {
		t.Fatalf("seat-limit blocked events = total %d rows %+v err %v", total, events, err)
	}
	if events[0].ReasonCode != "DEVICE_SEAT_IP_LIMIT" || events[0].Action != model.IPActionActivate {
		t.Fatalf("seat-limit blocked event = %+v", events[0])
	}
	summary, totalSummary, err := s.ListLicenseIPActivity(ctx, lic.ID, x, 0, 10)
	if err != nil || totalSummary != 1 {
		t.Fatalf("seat-limit IP summary = total %d rows %+v err %v", totalSummary, summary, err)
	}
	if summary[0].BlockedCount != 1 || summary[0].UseCount != 3 {
		t.Fatalf("seat-limit IP aggregate = %+v", summary[0])
	}
}

func TestDeviceSeatIPLimitDoesNotRetroactivelyInvalidateSeats(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)
	ip := "203.0.113.60"

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "legacy-a", IdentifierType: "device", IPAddress: ip,
	}); err != nil {
		t.Fatalf("activate legacy A: %v", err)
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "legacy-b", IdentifierType: "device", IPAddress: ip,
	}); err != nil {
		t.Fatalf("activate legacy B: %v", err)
	}
	setDeviceSeatIPLimit(t, s, lic, true)
	for _, id := range []string{"legacy-a", "legacy-b"} {
		if _, err := svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: id, IPAddress: ip}); err != nil {
			t.Fatalf("verify historical seat %s after enabling limit: %v", id, err)
		}
	}
	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "new-c", IdentifierType: "device", IPAddress: ip,
	})
	requireAppCode(t, err, 409, "DEVICE_SEAT_IP_LIMIT")
}

func TestDeviceSeatIPLimitRequiresClientIP(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	svc, _ := newDeviceSeatService(t, s)
	setDeviceSeatIPLimit(t, s, lic, true)

	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "no-ip", IdentifierType: "device",
	})
	requireAppCode(t, err, 403, "IP_UNAVAILABLE")
}

func TestDeviceSeatIPLimitConcurrentClaims(t *testing.T) {
	t.Run("same IP allows one claim", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
		svc, _ := newDeviceSeatService(t, s)
		setDeviceSeatIPLimit(t, s, lic, true)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, identifier := range []string{"same-ip-a", "same-ip-b"} {
			wg.Add(1)
			go func(identifier string) {
				defer wg.Done()
				<-start
				_, err := svc.Activate(ctx, ActivateInput{
					LicenseKey: lic.LicenseKey, Identifier: identifier,
					IdentifierType: "device", IPAddress: "203.0.113.70",
				})
				errs <- err
			}(identifier)
		}
		close(start)
		wg.Wait()
		close(errs)

		success, blocked := 0, 0
		for err := range errs {
			if err == nil {
				success++
				continue
			}
			var ae *apperr.AppError
			if errors.As(err, &ae) && ae.Code == "DEVICE_SEAT_IP_LIMIT" {
				blocked++
				continue
			}
			t.Fatalf("unexpected concurrent activation error: %v", err)
		}
		if success != 1 || blocked != 1 {
			t.Fatalf("same-IP concurrent claims: success=%d blocked=%d, want 1/1", success, blocked)
		}
	})

	t.Run("different IPs both claim", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
		svc, _ := newDeviceSeatService(t, s)
		setDeviceSeatIPLimit(t, s, lic, true)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for i, ip := range []string{"203.0.113.71", "203.0.113.72"} {
			wg.Add(1)
			go func(i int, ip string) {
				defer wg.Done()
				<-start
				_, err := svc.Activate(ctx, ActivateInput{
					LicenseKey:     lic.LicenseKey,
					Identifier:     []string{"diff-ip-a", "diff-ip-b"}[i],
					IdentifierType: "device", IPAddress: ip,
				})
				errs <- err
			}(i, ip)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("different-IP concurrent activation: %v", err)
			}
		}
	})

	t.Run("restore and new claim cannot both take the same IP", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
		svc, _ := newDeviceSeatService(t, s)
		setDeviceSeatIPLimit(t, s, lic, true)

		const ip = "203.0.113.73"
		first, err := svc.Activate(ctx, ActivateInput{
			LicenseKey: lic.LicenseKey, Identifier: "restore-race-a",
			IdentifierType: "device", IPAddress: ip,
		})
		if err != nil {
			t.Fatalf("activate seat to restore: %v", err)
		}
		if _, err := s.RevokeDeviceSeat(ctx, lic.ID, first.DeviceSeatID); err != nil {
			t.Fatalf("revoke seat before race: %v", err)
		}

		start := make(chan struct{})
		restoreErr := make(chan error, 1)
		claimErr := make(chan error, 1)
		go func() {
			<-start
			_, err := s.RestoreDeviceSeat(ctx, lic.ID, first.DeviceSeatID)
			restoreErr <- err
		}()
		go func() {
			<-start
			_, err := svc.Activate(ctx, ActivateInput{
				LicenseKey: lic.LicenseKey, Identifier: "restore-race-b",
				IdentifierType: "device", IPAddress: ip,
			})
			claimErr <- err
		}()
		close(start)
		re := <-restoreErr
		ce := <-claimErr
		if (re == nil) == (ce == nil) {
			t.Fatalf("restore/claim race: restore=%v claim=%v, want exactly one success", re, ce)
		}
		if re != nil && !errors.Is(re, store.ErrDeviceSeatIPLimit) {
			t.Fatalf("restore race error = %v, want ErrDeviceSeatIPLimit", re)
		}
		if ce != nil {
			var ae *apperr.AppError
			if !errors.As(ce, &ae) || ae.Code != "DEVICE_SEAT_IP_LIMIT" {
				t.Fatalf("claim race error = %v, want DEVICE_SEAT_IP_LIMIT", ce)
			}
		}
	})
}
