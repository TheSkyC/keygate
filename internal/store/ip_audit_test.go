package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func boolPtr(v bool) *bool { return &v }

func TestLicenseIPPolicyAllowlistAndUsage(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 3)

	policy, err := s.GetLicenseIPPolicy(ctx, lic.ID)
	if err != nil {
		t.Fatalf("get default policy: %v", err)
	}
	if policy.IPWhitelistEnabled || policy.DeviceSeatIPLimitEnabled || len(policy.Allowlist) != 0 {
		t.Fatalf("default policy = %+v", policy)
	}
	if _, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, boolPtr(true), nil); !errors.Is(err, store.ErrIPAllowlistEmpty) {
		t.Fatalf("enable empty whitelist err = %v, want ErrIPAllowlistEmpty", err)
	}
	if _, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "not-a-cidr", "", ""); !errors.Is(err, store.ErrIPAllowlistInvalidCIDR) {
		t.Fatalf("invalid allowlist err = %v, want ErrIPAllowlistInvalidCIDR", err)
	}

	v4, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "203.0.113.9/24", " office ", "admin")
	if err != nil {
		t.Fatalf("add IPv4 allowlist: %v", err)
	}
	if v4.CIDR != "203.0.113.0/24" {
		t.Fatalf("normalized IPv4 CIDR = %q", v4.CIDR)
	}
	if _, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "203.0.113.9/24", "", ""); !errors.Is(err, store.ErrIPAllowlistExists) {
		t.Fatalf("duplicate allowlist err = %v, want ErrIPAllowlistExists", err)
	}
	v6, err := s.AddLicenseIPAllowlist(ctx, lic.ID, "2001:DB8::1", "host", "admin")
	if err != nil {
		t.Fatalf("add IPv6 allowlist: %v", err)
	}
	if v6.CIDR != "2001:db8::1/128" {
		t.Fatalf("normalized IPv6 CIDR = %q", v6.CIDR)
	}

	change, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, boolPtr(true), boolPtr(true))
	if err != nil {
		t.Fatalf("enable policies: %v", err)
	}
	if change.Before.IPWhitelistEnabled || change.Before.DeviceSeatIPLimitEnabled ||
		!change.After.IPWhitelistEnabled || !change.After.DeviceSeatIPLimitEnabled {
		t.Fatalf("policy change = %+v", change)
	}
	for ip, want := range map[string]bool{
		"203.0.113.42": true,
		"2001:db8::1":  true,
		"198.51.100.1": false,
		"2001:db8::2":  false,
	} {
		got, err := s.LicenseIPAllowed(ctx, lic.ID, ip)
		if err != nil {
			t.Fatalf("allowed %s: %v", ip, err)
		}
		if got != want {
			t.Errorf("LicenseIPAllowed(%s) = %v, want %v", ip, got, want)
		}
	}

	if _, err := s.DeleteLicenseIPAllowlist(ctx, lic.ID, v6.ID); err != nil {
		t.Fatalf("delete first allowlist while enabled: %v", err)
	}
	if _, err := s.DeleteLicenseIPAllowlist(ctx, lic.ID, v4.ID); !errors.Is(err, store.ErrIPAllowlistEmpty) {
		t.Fatalf("delete last enabled allowlist err = %v, want ErrIPAllowlistEmpty", err)
	}
	if _, err := s.UpdateLicenseIPPolicy(ctx, lic.ID, boolPtr(false), nil); err != nil {
		t.Fatalf("disable whitelist: %v", err)
	}
	if _, err := s.DeleteLicenseIPAllowlist(ctx, lic.ID, v4.ID); err != nil {
		t.Fatalf("delete last allowlist while disabled: %v", err)
	}

	record := func(ip, action, outcome, reason string, event bool) {
		t.Helper()
		if err := s.RecordLicenseIPUsage(ctx, store.LicenseIPUsageInput{
			LicenseID: lic.ID, Action: action, Outcome: outcome, ReasonCode: reason,
			IPAddress: ip, PeerIP: "[2001:DB8::5]:4321", RecordEvent: event,
		}); err != nil {
			t.Fatalf("record IP usage %s: %v", ip, err)
		}
	}
	record("::ffff:203.0.113.9", model.IPActionActivate, model.IPOutcomeAllowed, "", true)
	record("203.0.113.9", model.IPActionVerify, model.IPOutcomeAllowed, "", false)
	record("203.0.113.9", model.IPActionVerify, model.IPOutcomeBlocked, "IP_NOT_ALLOWED", true)
	record("2001:db8::99", model.IPActionVerify, model.IPOutcomeAllowed, "", false)
	record("", model.IPActionVerify, model.IPOutcomeAllowed, "", true) // ignored

	activity, total, err := s.ListLicenseIPActivity(ctx, lic.ID, "", 0, 50)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	if total != 2 || len(activity) != 2 {
		t.Fatalf("activity total=%d rows=%+v", total, activity)
	}
	var byIP = map[string]*model.LicenseIPSummary{}
	for _, row := range activity {
		byIP[row.IPAddress] = row
	}
	if row := byIP["203.0.113.9"]; row == nil || row.UseCount != 3 || row.BlockedCount != 1 ||
		row.LastAction != model.IPActionVerify || row.LastOutcome != model.IPOutcomeBlocked {
		t.Fatalf("IPv4 summary = %+v", row)
	}
	if row := byIP["2001:db8::99"]; row == nil || row.UseCount != 1 {
		t.Fatalf("IPv6 summary = %+v", row)
	}

	events, eventTotal, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{
		IPAddress: "203.0.113.9", Outcome: model.IPOutcomeBlocked,
	}, 0, 50)
	if err != nil {
		t.Fatalf("list blocked events: %v", err)
	}
	if eventTotal != 1 || len(events) != 1 || events[0].ReasonCode != "IP_NOT_ALLOWED" ||
		events[0].PeerIP != "2001:db8::5" {
		t.Fatalf("blocked events = total %d %+v", eventTotal, events)
	}

	from := time.Now().Add(time.Hour)
	if rows, n, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{From: &from}, 0, 50); err != nil || n != 0 || len(rows) != 0 {
		t.Fatalf("future event filter = rows %d total %d err %v", len(rows), n, err)
	}
}

func TestDeviceSeatRecordsClaimAndLastIP(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 3)

	first, err := s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "ip-machine-a", IdentifierType: "device",
		IPAddress: "::ffff:198.51.100.7",
	}, 3, lic.LicenseKey, 0)
	if err != nil {
		t.Fatalf("activate seat: %v", err)
	}
	if first.Seat.ClaimIP != "198.51.100.7" || first.Seat.LastIP != "198.51.100.7" || first.Seat.LastSeenAt == nil {
		t.Fatalf("new seat IP fields = %+v", first.Seat)
	}

	act, err := s.FindActivation(ctx, lic.ID, "ip-machine-a")
	if err != nil {
		t.Fatalf("find activation: %v", err)
	}
	if act.IPAddress != "198.51.100.7" || act.LastIP != "198.51.100.7" {
		t.Fatalf("activation IP fields = first %q last %q", act.IPAddress, act.LastIP)
	}
	if _, _, err := s.VerifyDeviceSeat(ctx, lic.ID, act.ID, first.Seat.ID, "ip-machine-a", "2001:DB8::1", 0); err != nil {
		t.Fatalf("verify seat from new IP: %v", err)
	}
	listed, err := s.ListDeviceSeats(ctx, lic.ID, "all", store.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list seats: %v", err)
	}
	seat := listed.Seats[0]
	if seat.ClaimIP != "198.51.100.7" || seat.LastIP != "2001:db8::1" || seat.LastSeenAt == nil {
		t.Fatalf("seat IP after verify = %+v", seat)
	}
	act, err = s.FindActivation(ctx, lic.ID, "ip-machine-a")
	if err != nil {
		t.Fatalf("reload activation: %v", err)
	}
	if act.IPAddress != "198.51.100.7" || act.LastIP != "2001:db8::1" || act.LastSeenAt == nil {
		t.Fatalf("activation IP after verify = first %q last %q", act.IPAddress, act.LastIP)
	}

	repeat, err := s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "ip-machine-a", IdentifierType: "device",
		IPAddress: "203.0.113.23",
	}, 3, lic.LicenseKey, 0)
	if err != nil {
		t.Fatalf("repeat activation: %v", err)
	}
	if !repeat.AlreadyActivated || !repeat.IPChanged || repeat.Seat.ClaimIP != "198.51.100.7" || repeat.Seat.LastIP != "203.0.113.23" {
		t.Fatalf("repeat activation = %+v seat %+v", repeat, repeat.Seat)
	}
}

func TestInvalidClientIPIsNotStored(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	_, lic := deviceSeatFixture(t, s, ctx, 3)
	seat, err := s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "invalid-ip-seat", IdentifierType: "device",
		IPAddress: "not-an-ip",
	}, 3, lic.LicenseKey, 0)
	if err != nil {
		t.Fatalf("activate seat with invalid IP: %v", err)
	}
	if seat.Seat.ClaimIP != "" || seat.Seat.LastIP != "" || seat.Seat.LastSeenAt != nil {
		t.Fatalf("device seat stored invalid IP data: %+v", seat.Seat)
	}
	act, err := s.FindActivation(ctx, lic.ID, "invalid-ip-seat")
	if err != nil {
		t.Fatalf("find activation: %v", err)
	}
	if act.IPAddress != "" || act.LastIP != "" || act.LastSeenAt != nil {
		t.Fatalf("activation stored invalid IP data: first=%q last=%q seen=%v",
			act.IPAddress, act.LastIP, act.LastSeenAt)
	}

	_, legacy := deviceSeatFixture(t, s, ctx, 3)
	legacyAct := &model.Activation{
		LicenseID: legacy.ID, Identifier: "invalid-ip-legacy", IdentifierType: "device",
		IPAddress: "still-not-an-ip",
	}
	if err := s.ActivateWithinLimit(ctx, legacyAct, 3); err != nil {
		t.Fatalf("legacy activation with invalid IP: %v", err)
	}
	if legacyAct.IPAddress != "" {
		t.Fatalf("activation argument kept invalid IP %q", legacyAct.IPAddress)
	}
	legacyAct, err = s.FindActivation(ctx, legacy.ID, "invalid-ip-legacy")
	if err != nil {
		t.Fatalf("find legacy activation: %v", err)
	}
	if legacyAct.IPAddress != "" || legacyAct.LastIP != "" || legacyAct.LastSeenAt != nil {
		t.Fatalf("legacy activation stored invalid IP data: first=%q last=%q seen=%v",
			legacyAct.IPAddress, legacyAct.LastIP, legacyAct.LastSeenAt)
	}
}

func TestLicenseIPEventsSampleAndPrune(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatFixture(t, s, ctx, 3)

	record := func() {
		t.Helper()
		if err := s.RecordLicenseIPUsage(ctx, store.LicenseIPUsageInput{
			LicenseID: lic.ID, Action: model.IPActionVerify,
			Outcome: model.IPOutcomeAllowed, IPAddress: "203.0.113.44",
		}); err != nil {
			t.Fatalf("record IP usage: %v", err)
		}
	}
	record()
	_, before, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil || before != 1 {
		t.Fatalf("first event total = %d, err %v, want 1", before, err)
	}
	record()
	_, stillOne, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil || stillOne != 1 {
		t.Fatalf("same-bucket event total = %d, err %v, want 1", stillOne, err)
	}

	if _, err := s.DB.ExecContext(ctx, `
		UPDATE license_ip_events
		   SET created_at = now() - interval '25 hours'
		 WHERE license_id = ? AND ip_address = ?`, lic.ID, "203.0.113.44"); err != nil {
		t.Fatalf("age event bucket: %v", err)
	}
	record()
	_, afterBucket, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil || afterBucket != 2 {
		t.Fatalf("next-bucket event total = %d, err %v, want 2", afterBucket, err)
	}

	if _, err := s.DB.ExecContext(ctx, `
		UPDATE license_ip_events SET created_at = now() - interval '120 days'
		 WHERE license_id = ?`, lic.ID); err != nil {
		t.Fatalf("age events: %v", err)
	}
	deleted, err := s.PruneLicenseIPEvents(ctx, time.Now().Add(-90*24*time.Hour))
	if err != nil || deleted != 2 {
		t.Fatalf("prune events = %d, err %v, want 2", deleted, err)
	}
	_, remaining, err := s.ListLicenseIPEvents(ctx, lic.ID, store.LicenseIPEventFilter{}, 0, 50)
	if err != nil || remaining != 0 {
		t.Fatalf("events after prune = %d, err %v, want 0", remaining, err)
	}
	_, summaryRows, err := s.ListLicenseIPActivity(ctx, lic.ID, "", 0, 50)
	if err != nil || summaryRows != 1 {
		t.Fatalf("summary after prune = %d, err %v, want 1", summaryRows, err)
	}
}
