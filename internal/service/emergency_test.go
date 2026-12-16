package service

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/emergency"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func clearEmergencyOperation(t *testing.T, s *store.Store, operation string) {
	t.Helper()
	if _, err := s.DB.NewRaw(`UPDATE emergency_switches
		SET revoked_at = now(), revoked_reason = 'test cleanup', updated_at = now()
		WHERE operation = ? AND revoked_at IS NULL`, operation).Exec(context.Background()); err != nil {
		t.Fatalf("clear emergency operation %s: %v", operation, err)
	}
}

func TestEmergencySwitchSnapshotScopeExpiryAndRevocation(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	clearEmergencyOperation(t, s, emergency.OperationVerify)
	now := time.Now().UTC()
	sw := &model.EmergencySwitch{
		Operation: emergency.OperationVerify, Reason: "test pause",
		StartsAt: now, ExpiresAt: now.Add(time.Minute), CreatedBy: "test",
	}
	if err := s.CreateEmergencySwitch(ctx, sw); err != nil {
		t.Fatalf("create emergency switch: %v", err)
	}
	if err := s.CreateEmergencySwitch(ctx, &model.EmergencySwitch{
		Operation: emergency.OperationVerify, Reason: "overlap",
		StartsAt: now, ExpiresAt: now.Add(time.Minute),
	}); !errors.Is(err, store.ErrEmergencySwitchActive) {
		t.Fatalf("overlapping switch = %v, want ErrEmergencySwitchActive", err)
	}

	svc := NewEmergencyService(s, slog.Default())
	if err := svc.Refresh(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if blocked, retry := svc.Active(emergency.OperationVerify); !blocked || retry < 1 {
		t.Fatalf("active verify = %v retry=%d", blocked, retry)
	}
	if blocked, _ := svc.Active(emergency.OperationActivate); blocked {
		t.Fatal("verify switch leaked into activate")
	}
	if _, err := s.RevokeEmergencySwitch(ctx, sw.ID, "admin", "resolved"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := svc.Refresh(ctx); err != nil {
		t.Fatalf("refresh after revoke: %v", err)
	}
	if blocked, _ := svc.Active(emergency.OperationVerify); blocked {
		t.Fatal("revoked switch still blocks")
	}
}

func TestEmergencySwitchExpiresAndRefreshFailureKeepsSnapshot(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	ctx := context.Background()
	clearEmergencyOperation(t, s, emergency.OperationDownload)
	now := time.Now().UTC()
	sw := &model.EmergencySwitch{
		Operation: emergency.OperationDownload, Reason: "short pause",
		StartsAt: now, ExpiresAt: now.Add(80 * time.Millisecond),
	}
	if err := s.CreateEmergencySwitch(ctx, sw); err != nil {
		t.Fatalf("create switch: %v", err)
	}
	svc := NewEmergencyService(s, slog.Default())
	if err := svc.Refresh(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if blocked, _ := svc.Active(emergency.OperationDownload); !blocked {
		t.Fatal("short switch is not active")
	}
	_ = s.Close() // subsequent refresh fails; the last good snapshot must remain usable
	if err := svc.Refresh(ctx); err == nil {
		t.Fatal("refresh on closed store unexpectedly succeeded")
	}
	if blocked, _ := svc.Active(emergency.OperationDownload); !blocked {
		t.Fatal("refresh failure dropped the last known active switch")
	}
	time.Sleep(100 * time.Millisecond)
	if blocked, _ := svc.Active(emergency.OperationDownload); blocked {
		t.Fatal("expired switch still blocks")
	}
}

func TestEmergencySeatClaimPausesDeviceSeatActivation(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	clearEmergencyOperation(t, s, emergency.OperationSeatClaim)
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	svc, _ := newDeviceSeatService(t, s)
	em := NewEmergencyService(s, slog.Default())
	svc.SetEmergency(em)

	now := time.Now().UTC()
	if err := s.CreateEmergencySwitch(ctx, &model.EmergencySwitch{
		Operation: emergency.OperationSeatClaim, Reason: "test seat pause",
		StartsAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("create switch: %v", err)
	}
	if err := em.Refresh(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "blocked-by-emergency", IdentifierType: "device",
	})
	requireAppCode(t, err, 503, "SERVICE_PAUSED")
}
