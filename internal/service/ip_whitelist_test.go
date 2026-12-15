package service

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func requireAppCode(t *testing.T, err error, status int, code string) {
	t.Helper()
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Status != status || ae.Code != code {
		t.Fatalf("error = %v, want %d %s", err, status, code)
	}
}

func TestLicenseServiceEnforcesIPWhitelist(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)

	// The service reads the policy fresh on every call, so the fixture's
	// license does not need to be reloaded after these admin operations.
	if _, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "203.0.113.0/24", "office", "admin"); err != nil {
		t.Fatalf("add allowlist: %v", err)
	}
	enabled := true
	if _, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, &enabled, nil); err != nil {
		t.Fatalf("enable whitelist: %v", err)
	}

	const disallowed = "198.51.100.7"
	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "blocked-machine", IdentifierType: "device",
		IPAddress: disallowed, PeerIP: "198.51.100.200:54321",
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	if strings.Contains(err.Error(), "203.0.113") {
		t.Fatalf("public denial leaked the allowlist: %v", err)
	}
	seats, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 10})
	if err != nil || seats.Total != 0 {
		t.Fatalf("blocked activation created seats: total=%d err=%v", seats.Total, err)
	}

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine", IdentifierType: "device",
		IPAddress: "203.0.113.25", PeerIP: "[2001:db8::55]:443",
	}); err != nil {
		t.Fatalf("allowed activation: %v", err)
	}
	_, err = svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine",
		IPAddress: disallowed, PeerIP: "198.51.100.200:54321",
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine",
		IPAddress: "203.0.113.99",
	}); err != nil {
		t.Fatalf("verify from another allowed address: %v", err)
	}
	_, err = svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine",
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_UNAVAILABLE")

	// Deactivation is deliberately exempt so a client can always clean up.
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine",
		IPAddress: disallowed, PeerIP: "198.51.100.200:54321",
	}); err != nil {
		t.Fatalf("deactivate from disallowed IP: %v", err)
	}

	summary, total, err := s.ListLicenseIPActivity(ctx, lic.ID, disallowed, 0, 10)
	if err != nil || total != 1 {
		t.Fatalf("blocked IP summary = total %d rows %+v err %v", total, summary, err)
	}
	if summary[0].UseCount != 3 || summary[0].BlockedCount != 2 ||
		summary[0].LastAction != model.IPActionDeactivate ||
		summary[0].LastOutcome != model.IPOutcomeAllowed {
		t.Fatalf("blocked IP aggregate = %+v", summary[0])
	}
	events, eventTotal, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{
		IPAddress: disallowed, Outcome: model.IPOutcomeBlocked,
	}, 0, 10)
	if err != nil || eventTotal != 2 {
		t.Fatalf("blocked events = total %d rows %+v err %v", eventTotal, events, err)
	}
	for _, event := range events {
		if event.ReasonCode != "IP_NOT_ALLOWED" || event.PeerIP != "198.51.100.200" {
			t.Fatalf("blocked event = %+v", event)
		}
	}
}

func TestPublicSDKServicesEnforceIPWhitelist(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	plan, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE plans
		   SET license_model = 'floating', floating_timeout = 30
		 WHERE id = ?`, plan.ID); err != nil {
		t.Fatalf("configure floating plan: %v", err)
	}
	if err := s.CreateEntitlement(ctx, &model.Entitlement{
		PlanID: plan.ID, Feature: "api_calls", ValueType: "quota",
		Value: "100", QuotaPeriod: "monthly",
	}); err != nil {
		t.Fatalf("create entitlement: %v", err)
	}
	if _, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "203.0.113.0/24", "office", "admin"); err != nil {
		t.Fatalf("add allowlist: %v", err)
	}
	enabled := true
	if _, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, &enabled, nil); err != nil {
		t.Fatalf("enable whitelist: %v", err)
	}

	usage := NewUsageService(s, nil, nil, slog.Default(), 0)
	entitlements := NewEntitlementService(s, slog.Default())
	floating := NewFloatingService(s, slog.Default(), nil)
	releases := NewReleaseService(ReleaseServiceConfig{Store: s, Logger: slog.Default()})
	const denied = "198.51.100.7"

	_, err := usage.RecordUsage(ctx, RecordUsageInput{
		LicenseKey: lic.LicenseKey, Feature: "api_calls", IPAddress: denied,
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = usage.GetQuotaStatusWithIP(ctx, lic.LicenseKey, "api_calls", "", denied, "")
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = entitlements.Check(ctx, CheckInput{LicenseKey: lic.LicenseKey, IPAddress: denied})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = floating.CheckOut(ctx, CheckOutInput{
		LicenseKey: lic.LicenseKey, Identifier: "denied-workspace", IPAddress: denied,
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = releases.FeedCutoffWithIP(ctx, lic.LicenseKey, lic.ProductID, denied, "")
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = releases.GenerateDownload(ctx, DownloadInput{
		LicenseKey: lic.LicenseKey, ProductID: lic.ProductID,
		Platform: "darwin-arm64", IPAddress: denied,
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")
	_, err = releases.GenerateDownload(ctx, DownloadInput{
		LicenseKey: lic.LicenseKey, ProductID: lic.ProductID,
		Platform: "darwin-arm64", IPAddress: "203.0.113.10",
	})
	requireAppCode(t, err, http.StatusNotFound, "RELEASE_NOT_FOUND")

	if _, err := floating.CheckOut(ctx, CheckOutInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-workspace", IPAddress: "203.0.113.10",
	}); err != nil {
		t.Fatalf("allowed floating checkout: %v", err)
	}
	// Check-in is exempt and must remain usable from the old address.
	if err := floating.CheckInWithIP(ctx, lic.LicenseKey, "allowed-workspace", "", denied, ""); err != nil {
		t.Fatalf("check-in from disallowed IP: %v", err)
	}

	summary, total, err := s.ListLicenseIPActivity(ctx, lic.ID, denied, 0, 10)
	if err != nil || total != 1 {
		t.Fatalf("denied IP summary = total %d rows %+v err %v", total, summary, err)
	}
	if summary[0].BlockedCount != 6 || summary[0].UseCount != 7 ||
		summary[0].LastAction != model.IPActionFloatingCheckin ||
		summary[0].LastOutcome != model.IPOutcomeAllowed {
		t.Fatalf("denied IP aggregate = %+v", summary[0])
	}
}
