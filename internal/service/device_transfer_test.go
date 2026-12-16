package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func putDeviceTransferPolicy(t *testing.T, s *store.Store, p model.DeviceTransferPolicy) *model.DeviceTransferPolicy {
	t.Helper()
	if p.QuotaWindowMinutes == 0 {
		p.QuotaWindowMinutes = 60
	}
	saved, err := s.UpsertDeviceTransferPolicy(context.Background(), &p)
	if err != nil {
		t.Fatalf("upsert device transfer policy: %v", err)
	}
	return saved
}

func requireDeviceTransferCode(t *testing.T, err error, status int, code string) *apperr.AppError {
	t.Helper()
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Status != status || ae.Code != code {
		t.Fatalf("error = %v, want %d %s", err, status, code)
	}
	return ae
}

func requireRetryAfter(t *testing.T, err *apperr.AppError) int {
	t.Helper()
	details, ok := err.Details.(map[string]any)
	if !ok {
		t.Fatalf("retry details = %#v, want map", err.Details)
	}
	retry, ok := details["retry_after"].(int)
	if !ok || retry < 1 {
		t.Fatalf("retry_after = %#v, want positive int", details["retry_after"])
	}
	return retry
}

func TestDeviceTransferDefaultPreservesBehaviorAndAuditsAllowedRelease(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	clearSystemDeviceTransferPolicy(t, s)
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)

	const identifier = "transfer-default-device"
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
		IPAddress: "::ffff:198.51.100.8",
	}); err != nil {
		t.Fatalf("activate device: %v", err)
	}
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier,
		IPAddress: "::ffff:198.51.100.8",
	}); err != nil {
		t.Fatalf("default device deactivate: %v", err)
	}

	var ev model.DeviceTransferEvent
	if err := s.DB.NewSelect().Model(&ev).Where("license_id = ?", lic.ID).Scan(ctx); err != nil {
		t.Fatalf("load transfer event: %v", err)
	}
	if ev.Decision != model.DeviceTransferDecisionAllowed || ev.ReasonCode != "allowed" ||
		ev.DeviceRef != model.DeviceSeatReference(identifier) || ev.IPAddress != "198.51.100.8" ||
		ev.PolicyScopeType != risk.ScopeSystem || ev.PolicyScopeID != "" {
		t.Fatalf("allowed transfer event = %+v", ev)
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier,
	}); !isLicenseNotFound(err) {
		t.Fatalf("verify after deactivate = %v, want LICENSE_NOT_FOUND", err)
	}
}

func TestDeviceTransferPolicyDoesNotApplyToUserIdentifiers(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: false,
		QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})
	const identifier = "transfer-user@example.com"
	if err := s.CreateActivation(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: identifier, IdentifierType: "user",
	}); err != nil {
		t.Fatalf("create user activation: %v", err)
	}
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier,
	}); err != nil {
		t.Fatalf("non-device deactivate: %v", err)
	}
	var count int
	if err := s.DB.NewRaw(`SELECT count(*) FROM device_transfer_events WHERE license_id = ?`, lic.ID).Scan(ctx, &count); err != nil {
		t.Fatalf("count transfer events: %v", err)
	}
	if count != 0 {
		t.Fatalf("non-device release wrote %d transfer events", count)
	}
	if _, err := s.FindActivation(ctx, lic.ID, identifier); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("user activation after deactivate = %v, want deleted", err)
	}
}

func TestDeviceTransferDisabledKeepsActivationAndAuditsBlock(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: false,
		QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})
	const identifier = "transfer-disabled-device"
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
	}); err != nil {
		t.Fatalf("activate device: %v", err)
	}

	err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier, IPAddress: "198.51.100.9",
	})
	requireDeviceTransferCode(t, err, 403, "DEVICE_TRANSFER_DISABLED")
	if _, err := s.FindActivation(ctx, lic.ID, identifier); err != nil {
		t.Fatalf("blocked deactivate removed activation: %v", err)
	}
	var ev model.DeviceTransferEvent
	if err := s.DB.NewSelect().Model(&ev).Where("license_id = ?", lic.ID).Scan(ctx); err != nil {
		t.Fatalf("load blocked event: %v", err)
	}
	if ev.Decision != model.DeviceTransferDecisionDenied || ev.ReasonCode != "transfer_disabled" {
		t.Fatalf("blocked event = %+v", ev)
	}
	waitForAuditAction(t, s, lic.ID, "device_transfer_blocked")
}

func TestDeviceTransferCooldownAndQuotaWindow(t *testing.T) {
	t.Run("cooldown", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
		svc, _ := newDeviceSeatService(t, s)
		putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
			ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: true,
			CooldownSeconds: 3600, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
		})
		const identifier = "transfer-cooldown-device"
		activate := func() {
			t.Helper()
			if _, err := svc.Activate(ctx, ActivateInput{
				LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
			}); err != nil {
				t.Fatalf("activate device: %v", err)
			}
		}
		activate()
		if err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier}); err != nil {
			t.Fatalf("first deactivate: %v", err)
		}
		activate()
		err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier})
		ae := requireDeviceTransferCode(t, err, 429, "DEVICE_TRANSFER_COOLDOWN")
		if retry := requireRetryAfter(t, ae); retry < 1 || retry > 3600 {
			t.Fatalf("cooldown retry_after = %d", retry)
		}
		if _, err := s.FindActivation(ctx, lic.ID, identifier); err != nil {
			t.Fatalf("cooldown denial removed activation: %v", err)
		}
		if _, err := s.DB.NewRaw(`UPDATE device_transfer_events SET created_at = now() - interval '2 hours'
			WHERE license_id = ? AND decision = 'allowed'`, lic.ID).Exec(ctx); err != nil {
			t.Fatalf("age transfer event: %v", err)
		}
		if err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier}); err != nil {
			t.Fatalf("deactivate after cooldown: %v", err)
		}
	})

	t.Run("quota deny", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
		svc, _ := newDeviceSeatService(t, s)
		putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
			ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: true,
			QuotaLimit: 1, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
		})
		const identifier = "transfer-quota-device"
		activate := func() {
			t.Helper()
			if _, err := svc.Activate(ctx, ActivateInput{
				LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
			}); err != nil {
				t.Fatalf("activate device: %v", err)
			}
		}
		activate()
		if err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier}); err != nil {
			t.Fatalf("first deactivate: %v", err)
		}
		activate()
		err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier})
		ae := requireDeviceTransferCode(t, err, 429, "DEVICE_TRANSFER_LIMIT")
		if retry := requireRetryAfter(t, ae); retry < 1 || retry > 3600 {
			t.Fatalf("quota retry_after = %d", retry)
		}
		if _, err := s.FindActivation(ctx, lic.ID, identifier); err != nil {
			t.Fatalf("quota denial removed activation: %v", err)
		}
		if _, err := s.DB.NewRaw(`UPDATE device_transfer_events SET created_at = now() - interval '2 hours'
			WHERE license_id = ? AND decision = 'allowed'`, lic.ID).Exec(ctx); err != nil {
			t.Fatalf("age transfer event: %v", err)
		}
		if err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier}); err != nil {
			t.Fatalf("deactivate after quota window: %v", err)
		}
	})

	t.Run("quota review", func(t *testing.T) {
		s := setupDeviceSeatServiceDB(t)
		defer s.Close()
		ctx := context.Background()
		_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
		svc, _ := newDeviceSeatService(t, s)
		putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
			ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: true,
			QuotaLimit: 1, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionReview,
		})
		const identifier = "transfer-review-device"
		activate := func() {
			t.Helper()
			if _, err := svc.Activate(ctx, ActivateInput{
				LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
			}); err != nil {
				t.Fatalf("activate device: %v", err)
			}
		}
		activate()
		if err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier}); err != nil {
			t.Fatalf("first deactivate: %v", err)
		}
		activate()
		err := svc.Deactivate(ctx, DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: identifier})
		requireDeviceTransferCode(t, err, 403, "DEVICE_TRANSFER_REVIEW_REQUIRED")
		if _, err := s.FindActivation(ctx, lic.ID, identifier); err != nil {
			t.Fatalf("review denial removed activation: %v", err)
		}
		var ev model.DeviceTransferEvent
		if err := s.DB.NewSelect().Model(&ev).
			Where("license_id = ? AND decision = ?", lic.ID, model.DeviceTransferDecisionReviewRequired).
			Scan(ctx); err != nil {
			t.Fatalf("load review event: %v", err)
		}
		if ev.ReasonCode != "review_required" {
			t.Fatalf("review event = %+v", ev)
		}
	})
}

func TestDeviceTransferPolicyInheritanceOrder(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	plan, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeSystem, AllowTransfer: true, CooldownSeconds: 10,
		QuotaLimit: 1, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})
	t.Cleanup(func() { clearSystemDeviceTransferPolicy(t, s) })
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeProduct, ScopeID: lic.ProductID, AllowTransfer: true, CooldownSeconds: 20,
		QuotaLimit: 2, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopePlan, ScopeID: plan.ID, AllowTransfer: true, CooldownSeconds: 30,
		QuotaLimit: 3, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionReview,
	})
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: false, CooldownSeconds: 40,
		QuotaLimit: 4, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionReview,
	})

	cases := []struct {
		name                    string
		product, plan, license  string
		wantAllow               bool
		wantCooldown, wantQuota int
		wantAction              string
	}{
		{"system", "", "", "", true, 10, 1, model.DeviceTransferActionDeny},
		{"product", lic.ProductID, "", "", true, 20, 2, model.DeviceTransferActionDeny},
		{"plan", lic.ProductID, plan.ID, "", true, 30, 3, model.DeviceTransferActionReview},
		{"license", lic.ProductID, plan.ID, lic.ID, false, 40, 4, model.DeviceTransferActionReview},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.EffectiveDeviceTransferPolicy(ctx, tc.product, tc.plan, tc.license)
			if err != nil {
				t.Fatalf("effective policy: %v", err)
			}
			if got.AllowTransfer != tc.wantAllow || got.CooldownSeconds != tc.wantCooldown ||
				got.QuotaLimit != tc.wantQuota || got.OverLimitAction != tc.wantAction {
				t.Fatalf("effective policy = %+v", got)
			}
		})
	}
}

func TestDeviceTransferEventsFeedRiskMetrics(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: true,
		QuotaLimit: 1, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})
	const identifier = "transfer-metrics-device"
	ip := fmt.Sprintf("198.18.%d.%d", (time.Now().UnixNano()>>8)&255, time.Now().UnixNano()&255)
	activate := func() {
		t.Helper()
		if _, err := svc.Activate(ctx, ActivateInput{
			LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
		}); err != nil {
			t.Fatalf("activate device: %v", err)
		}
	}
	activate()
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier, IPAddress: ip,
	}); err != nil {
		t.Fatalf("allowed deactivate: %v", err)
	}
	activate()
	_ = svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: identifier, IPAddress: ip,
	})

	metrics, err := s.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		IPAddress: ip, DeviceRef: model.DeviceSeatReference(identifier),
		LicenseCreated: lic.CreatedAt, Windows: []string{"1h"},
		RuleKeys: []string{"seat.transfer_burst", "ip.seat_transfer_burst", "license.device_churn", "device.multi_license_transfer"},
	})
	if err != nil {
		t.Fatalf("risk metrics: %v", err)
	}
	w := metrics["1h"]
	for key, want := range map[string]int64{
		"transfers": 1, "transfer_attempts": 2, "transfer_denied_count": 1,
		"distinct_devices": 1, "distinct_ips": 1, "distinct_licenses": 1,
	} {
		if got, _ := w[key].(int64); got != want {
			t.Fatalf("metric %s = %#v, want %d", key, w[key], want)
		}
	}
}

func TestDeviceTransferQuotaSerializesConcurrentReleases(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 3)
	svc, _ := newDeviceSeatService(t, s)
	putDeviceTransferPolicy(t, s, model.DeviceTransferPolicy{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, AllowTransfer: true,
		QuotaLimit: 1, QuotaWindowMinutes: 60, OverLimitAction: model.DeviceTransferActionDeny,
	})

	const firstDevice, secondDevice = "transfer-race-device-a", "transfer-race-device-b"
	for _, identifier := range []string{firstDevice, secondDevice} {
		if _, err := svc.Activate(ctx, ActivateInput{
			LicenseKey: lic.LicenseKey, Identifier: identifier, IdentifierType: "device",
		}); err != nil {
			t.Fatalf("activate %s: %v", identifier, err)
		}
	}

	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, identifier := range []string{firstDevice, secondDevice} {
		wg.Add(1)
		go func(identifier string) {
			defer wg.Done()
			<-start
			errs <- svc.Deactivate(ctx, DeactivateInput{
				LicenseKey: lic.LicenseKey, Identifier: identifier, IPAddress: "198.51.100.12",
			})
		}(identifier)
	}
	close(start)
	wg.Wait()
	close(errs)

	var allowed, limited int
	for err := range errs {
		if err == nil {
			allowed++
			continue
		}
		var ae *apperr.AppError
		if errors.As(err, &ae) && ae.Code == "DEVICE_TRANSFER_LIMIT" {
			limited++
			continue
		}
		t.Fatalf("concurrent deactivate returned %v", err)
	}
	if allowed != 1 || limited != 1 {
		t.Fatalf("concurrent quota outcome allowed=%d limited=%d, want one each", allowed, limited)
	}
}

func waitForAuditAction(t *testing.T, s *store.Store, entityID, action string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		if err := s.DB.NewRaw(`SELECT count(*) FROM audit_logs WHERE entity_id = ? AND action = ?`,
			entityID, action).Scan(context.Background(), &count); err != nil {
			t.Fatalf("count audit %s: %v", action, err)
		}
		if count > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("audit %s for %s was not written", action, entityID)
}

func isLicenseNotFound(err error) bool {
	var ae *apperr.AppError
	return errors.As(err, &ae) && ae.Status == 404 && strings.HasPrefix(ae.Code, "LICENSE_NOT_FOUND")
}

func clearSystemDeviceTransferPolicy(t *testing.T, s *store.Store) {
	t.Helper()
	if _, err := s.DB.NewRaw(`DELETE FROM device_transfer_policies WHERE scope_type = 'system'`).Exec(context.Background()); err != nil {
		t.Fatalf("clear system device transfer policy: %v", err)
	}
}
