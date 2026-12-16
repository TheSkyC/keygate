package service

import (
	"context"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

func TestDeletingActivationInvalidatesOnlineVerificationButNotOfflineToken(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 1)
	svc, privateKey := newDeviceSeatService(t, s)

	activated, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "offline-boundary-device", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	activation, err := s.FindActivation(ctx, lic.ID, "offline-boundary-device")
	if err != nil {
		t.Fatalf("find activation: %v", err)
	}
	if err := s.DeleteActivation(ctx, activation.ID); err != nil {
		t.Fatalf("delete activation: %v", err)
	}

	// The next online call reads the activation row and fails immediately.
	_, err = svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "offline-boundary-device",
	})
	requireDeviceSeatSDKNotFound(t, err, "online verify after deleting activation")

	// A signed offline token is verified locally. Deleting the server row
	// cannot recall it before its signed expiry; TTL/deadline clamping is
	// the only server-side bound.
	offline, err := license.Verify(activated.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("offline token should remain cryptographically valid: %v", err)
	}
	if offline.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("offline token expires at %d, want a future TTL", offline.ExpiresAt)
	}
}

func TestRiskRestrictionsApplyImmediatelyAndOnlyToMatchingOperations(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	rs := newTestRiskService(t, s)
	svc, _ := newDeviceSeatService(t, s)
	svc.SetRisk(rs)

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-a", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("activate first device: %v", err)
	}
	expires := time.Now().UTC().Add(time.Hour)

	verifyHold := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: lic.ID, Action: risk.ActionBlockVerify,
		Reason: "verify hold", ExpiresAt: expires, CreatedBy: "test",
	}
	if err := s.CreateRiskRestriction(ctx, verifyHold); err != nil {
		t.Fatalf("create verify restriction: %v", err)
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-a",
	}); err == nil {
		t.Fatal("verify was allowed while block_verify was active")
	} else {
		requireAppCode(t, err, 403, "LICENSE_RESTRICTED")
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-b", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("block_verify must not affect activation: %v", err)
	}
	if _, err := s.RevokeRiskRestriction(ctx, verifyHold.ID, "test", "resolved"); err != nil {
		t.Fatalf("revoke verify restriction: %v", err)
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-a",
	}); err != nil {
		t.Fatalf("verify after revoking restriction: %v", err)
	}

	activationHold := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: lic.ID, Action: risk.ActionBlockActivation,
		Reason: "activation hold", ExpiresAt: expires, CreatedBy: "test",
	}
	if err := s.CreateRiskRestriction(ctx, activationHold); err != nil {
		t.Fatalf("create activation restriction: %v", err)
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-c", IdentifierType: "device",
	}); err == nil {
		t.Fatal("activation was allowed while block_activation was active")
	} else {
		requireAppCode(t, err, 403, "LICENSE_RESTRICTED")
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-a",
	}); err != nil {
		t.Fatalf("block_activation must not affect verify: %v", err)
	}
	if _, err := s.RevokeRiskRestriction(ctx, activationHold.ID, "test", "resolved"); err != nil {
		t.Fatalf("revoke activation restriction: %v", err)
	}
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "restriction-c", IdentifierType: "device",
	}); err != nil {
		t.Fatalf("activation after revoking restriction: %v", err)
	}
}
