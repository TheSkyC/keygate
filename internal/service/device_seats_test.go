package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func setupDeviceSeatServiceDB(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("skipping integration test: TEST_DATABASE_URL not set")
	}
	s, err := store.New(dsn)
	if err != nil {
		t.Skipf("skipping integration test: %v", err)
	}
	return s
}

func deviceSeatServiceFixture(t *testing.T, s *store.Store, ctx context.Context, maxActivations int) (*model.Plan, *model.License) {
	t.Helper()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	product := &model.Product{
		Name: "Device Seat Service", Slug: "device-seat-service-" + suffix, Type: "desktop",
	}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Device Seat Service", Slug: "device-seat-service-plan-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: maxActivations,
		ActivationTermMinutes: 24 * 60, ActivationTermDays: 1,
		ActivationTermScope: model.ActivationTermScopeDevice,
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "device-seat-service-" + suffix + "@example.com",
		LicenseKey: "DEV-SEAT-SERVICE-" + suffix, Status: model.StatusActive,
	}
	if err := s.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		t.Fatalf("create license: %v", err)
	}
	return plan, lic
}

func newDeviceSeatService(t *testing.T, s *store.Store) (*LicenseService, ed25519.PrivateKey) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	return NewLicenseService(s, privateKey, slog.Default(), nil, nil), privateKey
}

func TestDeviceSeatActivationAndVerificationUseIndependentDeadlines(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, privateKey := newDeviceSeatService(t, s)

	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", IdentifierType: "device", Nonce: "nonce-machine-a",
	})
	if err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	if first.ValidUntil == nil || first.DeviceSeatID == "" {
		t.Fatalf("first activation omitted seat deadline or id: %+v", first)
	}
	firstToken, err := license.Verify(first.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify first token: %v", err)
	}
	if firstToken.DeviceSeatID != first.DeviceSeatID {
		t.Fatalf("token seat id = %q, want %q", firstToken.DeviceSeatID, first.DeviceSeatID)
	}
	if firstToken.ValidUntil != first.ValidUntil.Unix() {
		t.Fatalf("token vun = %d, want %d", firstToken.ValidUntil, first.ValidUntil.Unix())
	}
	if firstToken.ExpiresAt > first.ValidUntil.Unix() {
		t.Fatalf("token expires at %d, after device seat deadline %d", firstToken.ExpiresAt, first.ValidUntil.Unix())
	}
	if firstToken.GraceDays != 0 {
		t.Fatalf("token grace = %d, want zero", firstToken.GraceDays)
	}

	time.Sleep(20 * time.Millisecond)
	second, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-b", IdentifierType: "device", Nonce: "nonce-machine-b",
	})
	if err != nil {
		t.Fatalf("activate second device: %v", err)
	}
	if second.ValidUntil == nil || !second.ValidUntil.After(*first.ValidUntil) {
		t.Fatalf("second device deadline %v did not follow first %v", second.ValidUntil, first.ValidUntil)
	}
	secondToken, err := license.Verify(second.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify second token: %v", err)
	}
	if secondToken.DeviceSeatID == firstToken.DeviceSeatID {
		t.Fatalf("two devices shared device seat id %q", secondToken.DeviceSeatID)
	}

	time.Sleep(20 * time.Millisecond)
	verified, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", Nonce: "nonce-verify-a",
	})
	if err != nil {
		t.Fatalf("verify first device: %v", err)
	}
	verifiedToken, err := license.Verify(verified.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify reissued token: %v", err)
	}
	if verifiedToken.DeviceSeatID != firstToken.DeviceSeatID {
		t.Fatalf("verification changed seat id: %q != %q", verifiedToken.DeviceSeatID, firstToken.DeviceSeatID)
	}
	if verifiedToken.ValidUntil != firstToken.ValidUntil {
		t.Fatalf("verification reset the seat deadline: %d != %d", verifiedToken.ValidUntil, firstToken.ValidUntil)
	}
}

func TestDeviceSeatTokenClampsToLicenseWideDeadline(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	until := time.Now().Add(30 * time.Minute).UTC().Truncate(time.Second)
	if _, err := s.DB.NewRaw(
		"UPDATE licenses SET valid_until = ? WHERE id = ?", until, lic.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("set license-wide deadline: %v", err)
	}
	svc, privateKey := newDeviceSeatService(t, s)

	result, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if result.ValidUntil == nil || !result.ValidUntil.Equal(until) {
		t.Fatalf("activation deadline = %v, want licence-wide deadline %v", result.ValidUntil, until)
	}
	token, err := license.Verify(result.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	if token.ValidUntil != until.Unix() {
		t.Fatalf("token vun = %d, want licence-wide deadline %d", token.ValidUntil, until.Unix())
	}
	if token.ExpiresAt > until.Unix() {
		t.Fatalf("token expires at %d, after licence-wide deadline %d", token.ExpiresAt, until.Unix())
	}
}

func TestDeviceScopedActivationRequiresDeviceIdentifier(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	svc, _ := newDeviceSeatService(t, s)

	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "user@example.com", IdentifierType: "user",
	})
	var appErr *apperr.AppError
	if !errors.As(err, &appErr) || appErr.Code != "DEVICE_FINGERPRINT_REQUIRED" || appErr.Status != 400 {
		t.Fatalf("user identifier activation error = %v, want 400 DEVICE_FINGERPRINT_REQUIRED", err)
	}
}

func TestDeviceSeatVerifyFailsClosedAfterExpiry(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	svc, _ := newDeviceSeatService(t, s)

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET valid_until = now() - interval '1 second' WHERE license_id = ?",
		lic.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("expire seat: %v", err)
	}

	_, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a",
	})
	var appErr *apperr.AppError
	if !errors.As(err, &appErr) || appErr.Code != "LICENSE_NOT_FOUND" || appErr.Status != 404 {
		t.Fatalf("expired seat verification error = %v, want 404 LICENSE_NOT_FOUND", err)
	}
}

func TestDeviceSeatExpiryIsIsolatedPerDevice(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	svc, privateKey := newDeviceSeatService(t, s)

	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	second, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-b", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate second device: %v", err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET valid_until = now() - interval '1 second' WHERE id = ?",
		first.DeviceSeatID,
	).Exec(ctx); err != nil {
		t.Fatalf("expire first device seat: %v", err)
	}

	_, err = svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a",
	})
	var appErr *apperr.AppError
	if !errors.As(err, &appErr) || appErr.Code != "LICENSE_NOT_FOUND" || appErr.Status != 404 {
		t.Fatalf("expired device verification error = %v, want 404 LICENSE_NOT_FOUND", err)
	}
	_, err = svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-a", IdentifierType: "device",
	})
	appErr = nil
	if !errors.As(err, &appErr) || appErr.Code != "DEVICE_SEAT_EXPIRED" || appErr.Status != 403 {
		t.Fatalf("expired device reactivation error = %v, want 403 DEVICE_SEAT_EXPIRED", err)
	}

	verified, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-b", Nonce: "verify-active-b",
	})
	if err != nil {
		t.Fatalf("verify active second device: %v", err)
	}
	token, err := license.Verify(verified.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify second device token: %v", err)
	}
	if token.DeviceSeatID != second.DeviceSeatID {
		t.Fatalf("second token seat id = %q, want %q", token.DeviceSeatID, second.DeviceSeatID)
	}
	if second.ValidUntil == nil || token.ValidUntil != second.ValidUntil.Unix() {
		t.Fatalf("second token vun = %d, want %v", token.ValidUntil, second.ValidUntil)
	}
	if token.ExpiresAt > token.ValidUntil {
		t.Fatalf("second token expires at %d, after device deadline %d", token.ExpiresAt, token.ValidUntil)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != 2 {
		t.Fatalf("device seats after expired reactivation = %d, want 2", count)
	}
}

func TestDeviceSeatAdminChangesControlOnlineVerification(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	svc, privateKey := newDeviceSeatService(t, s)

	activated, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-admin", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate: %v", err)
	}

	past := time.Now().Add(-time.Minute).UTC()
	if _, err := s.SetDeviceSeatValidUntil(ctx, lic.ID, activated.DeviceSeatID, past, nil); err != nil {
		t.Fatalf("set past deadline: %v", err)
	}
	_, err = svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: "machine-admin"})
	requireDeviceSeatSDKNotFound(t, err, "verify after admin shortened deadline")

	future := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	note := "人工补发"
	if _, err := s.SetDeviceSeatValidUntil(ctx, lic.ID, activated.DeviceSeatID, future, &note); err != nil {
		t.Fatalf("set future deadline: %v", err)
	}
	verified, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-admin", Nonce: "nonce-after-extension",
	})
	if err != nil {
		t.Fatalf("verify after admin extended deadline: %v", err)
	}
	token, err := license.Verify(verified.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	if token.ValidUntil != future.Unix() || token.ExpiresAt > future.Unix() {
		t.Fatalf("token deadline = vun %d exp %d, want vun %d and exp <= it",
			token.ValidUntil, token.ExpiresAt, future.Unix())
	}

	if _, err := s.RevokeDeviceSeat(ctx, lic.ID, activated.DeviceSeatID); err != nil {
		t.Fatalf("revoke seat: %v", err)
	}
	_, err = svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: "machine-admin"})
	requireDeviceSeatSDKNotFound(t, err, "verify after admin revoked seat")

	if _, err := s.RestoreDeviceSeat(ctx, lic.ID, activated.DeviceSeatID); err != nil {
		t.Fatalf("restore seat: %v", err)
	}
	if _, err := svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: "machine-admin"}); err != nil {
		t.Fatalf("verify after admin restored seat: %v", err)
	}
}

func TestDeviceSeatLicenseLifecycleBlocksEveryDevice(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	svc, _ := newDeviceSeatService(t, s)

	for _, identifier := range []string{"machine-lifecycle-a", "machine-lifecycle-b"} {
		if _, err := svc.Activate(ctx, ActivateInput{
			LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
		}); err != nil {
			t.Fatalf("activate %s: %v", identifier, err)
		}
	}

	for _, tc := range []struct {
		name   string
		update string
	}{
		{"revoked", "UPDATE licenses SET status = 'revoked' WHERE id = ?"},
		{"suspended", "UPDATE licenses SET status = 'suspended', valid_until = NULL WHERE id = ?"},
		{"expired", "UPDATE licenses SET status = 'active', valid_until = now() - interval '1 minute' WHERE id = ?"},
	} {
		if _, err := s.DB.NewRaw(tc.update, lic.ID).Exec(ctx); err != nil {
			t.Fatalf("set license %s: %v", tc.name, err)
		}
		for _, identifier := range []string{"machine-lifecycle-a", "machine-lifecycle-b"} {
			_, err := svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: identifier})
			requireDeviceSeatSDKNotFound(t, err, "verify while license is "+tc.name)
		}
	}
}

func TestDeviceSeatSurvivesKeyRotationWithoutResettingTerm(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	svc, _ := newDeviceSeatService(t, s)

	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "machine-rotated", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate before rotation: %v", err)
	}
	originalDeadline := *first.ValidUntil

	newKey, removed, err := s.RotateLicenseKey(ctx, lic.ID)
	if err != nil {
		t.Fatalf("rotate license key: %v", err)
	}
	if len(removed) != 1 {
		t.Fatalf("rotated key removed %d activations, want 1", len(removed))
	}
	_, err = svc.Verify(ctx, VerifyInput{LicenseKey: lic.LicenseKey, Identifier: "machine-rotated"})
	requireDeviceSeatSDKNotFound(t, err, "verify with rotated-out key")

	time.Sleep(20 * time.Millisecond)
	again, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: newKey, Identifier: "machine-rotated", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("reactivate with new key: %v", err)
	}
	if again.DeviceSeatID != first.DeviceSeatID || again.ValidUntil == nil ||
		!again.ValidUntil.Equal(originalDeadline) {
		t.Fatalf("reactivation changed seat or deadline: before id=%s until=%v after id=%s until=%v",
			first.DeviceSeatID, originalDeadline, again.DeviceSeatID, again.ValidUntil)
	}
	count, err := s.CountDeviceSeats(ctx, lic.ID)
	if err != nil {
		t.Fatalf("count device seats: %v", err)
	}
	if count != 1 {
		t.Fatalf("device seats after rotation and reactivation = %d, want 1", count)
	}
}

func requireDeviceSeatSDKNotFound(t *testing.T, err error, action string) {
	t.Helper()
	var appErr *apperr.AppError
	if !errors.As(err, &appErr) || appErr.Code != "LICENSE_NOT_FOUND" || appErr.Status != 404 {
		t.Fatalf("%s error = %v, want 404 LICENSE_NOT_FOUND", action, err)
	}
}
