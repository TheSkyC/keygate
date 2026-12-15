package service

import (
	"context"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestLicenseServiceDropsInvalidClientIP(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "invalid-ip-machine", IdentifierType: "device",
		IPAddress: "not-an-ip", PeerIP: "also-not-an-ip",
	}); err != nil {
		t.Fatalf("activate with invalid IP: %v", err)
	}
	seats, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 10})
	if err != nil || len(seats.Seats) != 1 {
		t.Fatalf("device seats = %+v, err %v", seats, err)
	}
	if seat := seats.Seats[0]; seat.ClaimIP != "" || seat.LastIP != "" || seat.LastSeenAt != nil {
		t.Fatalf("device seat stored invalid IP data: %+v", seat)
	}
	act, err := s.FindActivation(ctx, lic.ID, "invalid-ip-machine")
	if err != nil {
		t.Fatalf("find activation: %v", err)
	}
	if act.IPAddress != "" || act.LastIP != "" || act.LastSeenAt != nil {
		t.Fatalf("activation stored invalid IP data: first=%q last=%q seen=%v",
			act.IPAddress, act.LastIP, act.LastSeenAt)
	}
	if _, total, err := s.ListLicenseIPActivity(ctx, lic.ID, "", 0, 10); err != nil || total != 0 {
		t.Fatalf("invalid IP created audit rows: total=%d err=%v", total, err)
	}
}

func TestLicenseServiceRecordsIPAudit(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)

	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "ip-audit-machine", IdentifierType: "device",
		IPAddress: "::ffff:198.51.100.7",
	}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	for range 2 {
		if _, err := svc.Verify(ctx, VerifyInput{
			LicenseKey: lic.LicenseKey, Identifier: "ip-audit-machine",
			IPAddress: "2001:DB8::1",
		}); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "ip-audit-machine",
		IPAddress: "2001:db8::1",
	}); err != nil {
		t.Fatalf("deactivate: %v", err)
	}

	activity, total, err := s.ListLicenseIPActivity(ctx, lic.ID, "", 0, 50)
	if err != nil {
		t.Fatalf("list IP activity: %v", err)
	}
	if total != 2 || len(activity) != 2 {
		t.Fatalf("activity total=%d rows=%+v", total, activity)
	}
	byIP := map[string]*model.LicenseIPSummary{}
	for _, row := range activity {
		byIP[row.IPAddress] = row
	}
	if row := byIP["198.51.100.7"]; row == nil || row.UseCount != 1 {
		t.Fatalf("first-IP summary = %+v", row)
	}
	if row := byIP["2001:db8::1"]; row == nil || row.UseCount != 3 || row.LastAction != model.IPActionDeactivate {
		t.Fatalf("last-IP summary = %+v", row)
	}

	events, eventTotal, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil {
		t.Fatalf("list IP events: %v", err)
	}
	// activate + first verify on a new IP + deactivate. The second verify on
	// the same IP increments the aggregate without duplicating the detail row.
	if eventTotal != 3 || len(events) != 3 {
		t.Fatalf("events total=%d rows=%+v", eventTotal, events)
	}
	for _, event := range events {
		if event.IPAddress == "" || event.Action == "" || event.Outcome != model.IPOutcomeAllowed {
			t.Fatalf("unexpected IP event = %+v", event)
		}
	}

	seats, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list device seats: %v", err)
	}
	if len(seats.Seats) != 1 || seats.Seats[0].ClaimIP != "198.51.100.7" || seats.Seats[0].LastIP != "2001:db8::1" {
		t.Fatalf("device seat IP fields = %+v", seats.Seats)
	}
}
