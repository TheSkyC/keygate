package service

import (
	"context"
	"log/slog"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestPublicSDKServicesRecordIPAudit(t *testing.T) {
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

	usage := NewUsageService(s, nil, nil, slog.Default(), 0)
	entitlements := NewEntitlementService(s, slog.Default())
	floating := NewFloatingService(s, slog.Default(), nil)
	releases := NewReleaseService(ReleaseServiceConfig{Store: s, Logger: slog.Default()})

	const peer = "[2001:db8::99]:4321"
	if _, err := usage.RecordUsage(ctx, RecordUsageInput{
		LicenseKey: lic.LicenseKey, Feature: "api_calls", Quantity: 1,
		IPAddress: "198.51.100.10", PeerIP: peer,
	}); err != nil {
		t.Fatalf("record usage: %v", err)
	}
	if _, err := usage.GetQuotaStatusWithIP(ctx, lic.LicenseKey, "api_calls", "",
		"198.51.100.11", peer); err != nil {
		t.Fatalf("quota status: %v", err)
	}
	if _, err := entitlements.Check(ctx, CheckInput{
		LicenseKey: lic.LicenseKey, IPAddress: "198.51.100.12", PeerIP: peer,
	}); err != nil {
		t.Fatalf("entitlement check: %v", err)
	}
	if _, err := floating.CheckOut(ctx, CheckOutInput{
		LicenseKey: lic.LicenseKey, Identifier: "audit-workspace",
		IPAddress: "198.51.100.13", PeerIP: peer,
	}); err != nil {
		t.Fatalf("floating checkout: %v", err)
	}
	if _, err := floating.HeartbeatWithIP(ctx, lic.LicenseKey, "audit-workspace", "",
		"198.51.100.13", peer); err != nil {
		t.Fatalf("floating heartbeat: %v", err)
	}
	if err := floating.CheckInWithIP(ctx, lic.LicenseKey, "audit-workspace", "",
		"198.51.100.13", peer); err != nil {
		t.Fatalf("floating checkin: %v", err)
	}
	if _, err := releases.FeedCutoffWithIP(ctx, lic.LicenseKey, lic.ProductID,
		"198.51.100.14", peer); err != nil {
		t.Fatalf("feed cutoff: %v", err)
	}

	activity, total, err := s.ListLicenseIPActivity(ctx, lic.ID, "", 0, 50)
	if err != nil {
		t.Fatalf("list IP activity: %v", err)
	}
	if total != 5 || len(activity) != 5 {
		t.Fatalf("activity total = %d rows = %+v, want 5", total, activity)
	}
	byIP := map[string]*model.LicenseIPSummary{}
	for _, row := range activity {
		byIP[row.IPAddress] = row
	}
	floatingRow := byIP["198.51.100.13"]
	if floatingRow == nil || floatingRow.UseCount != 3 ||
		floatingRow.LastAction != model.IPActionFloatingCheckin ||
		floatingRow.LastOutcome != model.IPOutcomeAllowed {
		t.Fatalf("floating IP summary = %+v", floatingRow)
	}
	for _, ip := range []string{"198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.14"} {
		if row := byIP[ip]; row == nil || row.UseCount != 1 {
			t.Fatalf("summary for %s = %+v", ip, row)
		}
	}

	events, eventTotal, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{
		IPAddress: "198.51.100.13",
	}, 0, 50)
	if err != nil {
		t.Fatalf("list floating IP events: %v", err)
	}
	if eventTotal != 2 || len(events) != 2 {
		t.Fatalf("floating events = total %d rows %+v, want checkout and checkin", eventTotal, events)
	}
	for _, event := range events {
		if event.PeerIP != "2001:db8::99" {
			t.Fatalf("event peer IP = %q, want normalized direct peer", event.PeerIP)
		}
	}
}
