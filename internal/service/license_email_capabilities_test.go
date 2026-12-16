package service

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

// Email is contact information, not a credential gate. A license created
// without one must keep working through activation, verification, IP
// policy, the one-seat-per-IP rule, IP auditing and license-gated
// downloads.
func TestEmailLessLicenseKeepsSDKIPSeatAndDownloadCapabilities(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()

	plan, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	if _, err := s.DB.NewRaw("UPDATE licenses SET email = '' WHERE id = ?", lic.ID).Exec(ctx); err != nil {
		t.Fatalf("clear email: %v", err)
	}
	reloaded, err := s.FindLicenseByKey(ctx, lic.LicenseKey)
	if err != nil {
		t.Fatalf("reload email-less license: %v", err)
	}
	if reloaded.Email != "" {
		t.Fatalf("reloaded email = %q, want empty", reloaded.Email)
	}

	if _, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "203.0.113.0/24", "email-less", "test"); err != nil {
		t.Fatalf("add allowlist: %v", err)
	}
	whitelist, seatLimit := true, true
	if _, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, &whitelist, &seatLimit); err != nil {
		t.Fatalf("enable IP policies: %v", err)
	}

	release := &model.Release{
		ProductID: plan.ProductID, Version: "1.0.0", Channel: model.ReleaseChannelStable,
	}
	if err := s.CreateRelease(ctx, release); err != nil {
		t.Fatalf("create release: %v", err)
	}
	artifact := &model.ReleaseArtifact{ReleaseID: release.ID, Platform: "darwin-arm64"}
	if err := s.CreateArtifact(ctx, artifact); err != nil {
		t.Fatalf("create artifact: %v", err)
	}
	if err := s.UpdateArtifactFile(ctx, artifact.ID, "email-less/1.0.0", 10,
		strings.Repeat("ab", 32), "application/octet-stream"); err != nil {
		t.Fatalf("set artifact file: %v", err)
	}
	if err := s.PublishRelease(ctx, release.ID, false, ""); err != nil {
		t.Fatalf("publish release: %v", err)
	}

	svc, _ := newDeviceSeatService(t, s)
	const allowedIP = "203.0.113.10"
	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "email-less-a", IdentifierType: "device",
		IPAddress: allowedIP,
	})
	if err != nil {
		t.Fatalf("activate email-less license: %v", err)
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "email-less-a", IPAddress: allowedIP,
	}); err != nil {
		t.Fatalf("verify email-less license: %v", err)
	}

	// The device-seat single-IP switch still refuses a second seat on the
	// first one's IP, and the whitelist still refuses an unlisted IP.
	_, err = svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "email-less-b", IdentifierType: "device",
		IPAddress: allowedIP,
	})
	requireAppCode(t, err, http.StatusConflict, "DEVICE_SEAT_IP_LIMIT")
	const deniedIP = "198.51.100.10"
	_, err = svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "email-less-c", IdentifierType: "device",
		IPAddress: deniedIP,
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")

	// With no storage configured, reaching STORAGE_DISABLED proves the
	// download passed the license and IP policy gates. An unlisted IP is
	// still refused before that.
	releaseSvc := NewReleaseService(ReleaseServiceConfig{Store: s, Logger: slog.Default()})
	_, err = releaseSvc.GenerateDownload(ctx, DownloadInput{
		LicenseKey: lic.LicenseKey, ProductID: plan.ProductID,
		Platform: "darwin-arm64", Version: "1.0.0", IPAddress: allowedIP,
	})
	requireAppCode(t, err, http.StatusServiceUnavailable, "STORAGE_DISABLED")
	_, err = releaseSvc.GenerateDownload(ctx, DownloadInput{
		LicenseKey: lic.LicenseKey, ProductID: plan.ProductID,
		Platform: "darwin-arm64", Version: "1.0.0", IPAddress: deniedIP,
	})
	requireAppCode(t, err, http.StatusForbidden, "IP_NOT_ALLOWED")

	seats, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 10})
	if err != nil || len(seats.Seats) != 1 {
		t.Fatalf("email-less device seats = %d, %v; want one active seat", len(seats.Seats), err)
	}
	if seats.Seats[0].ID != first.DeviceSeatID || seats.Seats[0].ClaimIP != allowedIP {
		t.Fatalf("email-less device seat = %+v, want %s claiming %s", seats.Seats[0], first.DeviceSeatID, allowedIP)
	}

	events, total, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil || total == 0 || len(events) == 0 {
		t.Fatalf("email-less IP events = %d rows, %v; want recorded activity", len(events), err)
	}
	blocked, blockedTotal, err := s.ListLicenseIPEvents(ctx, lic.ID,
		store.LicenseIPEventFilter{Outcome: model.IPOutcomeBlocked}, 0, 50)
	if err != nil || blockedTotal == 0 || len(blocked) == 0 {
		t.Fatalf("email-less blocked IP events = %d rows, %v; want recorded refusals", len(blocked), err)
	}
}
