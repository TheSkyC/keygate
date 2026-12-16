package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func riskRequest(lic *model.License, operation, ip string) RiskCheckRequest {
	return RiskCheckRequest{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		LicenseCreated: lic.CreatedAt, LicenseStatus: lic.Status,
		LicenseValidUntil: lic.ValidUntil, Operation: operation, IPAddress: ip,
		DeviceRef: model.DeviceSeatReference("risk-test-device"),
	}
}

func seedFailedRiskMetrics(t *testing.T, s *store.Store, licenseID string, count int) {
	t.Helper()
	now := time.Now().UTC()
	obs := make([]store.RiskObservation, 0, count)
	for i := 0; i < count; i++ {
		obs = append(obs, store.RiskObservation{
			LicenseID: licenseID, Operation: risk.OperationVerify,
			Outcome: model.IPOutcomeFailed, At: now,
		})
	}
	if err := s.RecordRiskObservations(context.Background(), obs); err != nil {
		t.Fatalf("seed failed risk metrics: %v", err)
	}
}

func upsertGuardrail(t *testing.T, s *store.Store, rs *RiskService, g model.RiskGuardrail) {
	t.Helper()
	if _, err := s.UpsertRiskGuardrail(context.Background(), &g); err != nil {
		t.Fatalf("upsert guardrail: %v", err)
	}
	if err := rs.RefreshCache(context.Background()); err != nil {
		t.Fatalf("refresh risk cache: %v", err)
	}
}

func TestLicenseLifecycleUsableHonoursDeadlineAndTerminalStatuses(t *testing.T) {
	now := time.Now().UTC()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)
	cases := []struct {
		name       string
		status     string
		validUntil *time.Time
		want       bool
	}{
		{"active before deadline", model.StatusActive, &future, true},
		{"active after deadline", model.StatusActive, &past, false},
		{"trialing perpetual", model.StatusTrialing, nil, true},
		{"past due after deadline", model.StatusPastDue, &past, false},
		{"canceled before deadline", model.StatusCanceled, &future, true},
		{"canceled after deadline", model.StatusCanceled, &past, false},
		{"expired", model.StatusExpired, &future, false},
		{"revoked", model.StatusRevoked, nil, false},
		{"suspended", model.StatusSuspended, &future, false},
		{"unknown empty status fails open", "", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := licenseLifecycleUsable(tc.status, tc.validUntil, now); got != tc.want {
				t.Fatalf("licenseLifecycleUsable(%q) = %v, want %v", tc.status, got, tc.want)
			}
		})
	}
}

func TestRiskGuardrailRequiresExplicitAuditedManualOverride(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	if _, err := s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("status = ?", model.StatusExpired).Where("id = ?", lic.ID).Exec(ctx); err != nil {
		t.Fatalf("expire license: %v", err)
	}

	rs := newTestRiskService(t, s)
	blocked, err := rs.CheckManualRestriction(ctx, risk.SubjectLicense, lic.ID, false)
	if err != nil {
		t.Fatalf("check manual restriction: %v", err)
	}
	if blocked.Allowed || !blocked.Blocked || blocked.Reason != guardrailReasonInactive {
		t.Fatalf("inactive license guardrail = %+v", blocked)
	}
	override, err := rs.CheckManualRestriction(ctx, risk.SubjectLicense, lic.ID, true)
	if err != nil {
		t.Fatalf("check manual override: %v", err)
	}
	if !override.Allowed || !override.OverrideUsed {
		t.Fatalf("explicit override = %+v, want allowed and marked", override)
	}

	upsertGuardrail(t, s, rs, model.RiskGuardrail{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, ProtectInactive: true,
		NewLicenseProtectionMinutes: 0, MaxAutoDurationMinutes: 60, AllowManualOverride: false,
	})
	refused, err := rs.CheckManualRestriction(ctx, risk.SubjectLicense, lic.ID, true)
	if err != nil {
		t.Fatalf("check disabled override: %v", err)
	}
	if refused.Allowed || refused.Reason != guardrailReasonOverrideOff {
		t.Fatalf("disabled override = %+v, want guardrail refusal", refused)
	}
}

func TestRiskGuardrailDowngradesAutomaticRestrictionForNewLicense(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	seat, err := s.ActivateDeviceSeatForKey(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "protected-machine", IdentifierType: "device",
	}, 2, lic.LicenseKey, 0)
	if err != nil {
		t.Fatalf("activate device seat: %v", err)
	}
	_ = seat

	rs := newTestRiskService(t, s)
	upsertGuardrail(t, s, rs, model.RiskGuardrail{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, ProtectInactive: true,
		NewLicenseProtectionMinutes: 60, MaxAutoDurationMinutes: 60, AllowManualOverride: true,
	})
	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeEnforce, []risk.Rule{{
		RuleKey:    "license.verify_fail_burst",
		Conditions: risk.Condition{Field: "failed_verifications", Op: "gte", Value: 1},
		Actions:    []string{risk.ActionBlockVerify},
	}})
	if err := rs.RefreshCache(ctx); err != nil {
		t.Fatalf("refresh policy cache: %v", err)
	}
	seedFailedRiskMetrics(t, s, lic.ID, 1)

	if err := rs.Enforce(ctx, riskRequest(lic, risk.OperationVerify, "203.0.113.40")); err != nil {
		t.Fatalf("new-license guardrail should downgrade enforcement, got %v", err)
	}
	var restrictions int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_restrictions
		WHERE subject_type = 'license' AND subject_id = ? AND source = 'rule' AND status = 'active'`,
		lic.ID).Scan(ctx, &restrictions); err != nil {
		t.Fatalf("count restrictions: %v", err)
	}
	if restrictions != 0 {
		t.Fatalf("new-license protection created %d automatic restrictions, want 0", restrictions)
	}
	events, total, err := s.ListRiskEvents(ctx, store.RiskEventFilter{LicenseID: lic.ID, Limit: 10})
	if err != nil || total != 1 || len(events) != 1 {
		t.Fatalf("risk events = %d %+v err=%v", total, events, err)
	}
	if events[0].Decision != risk.DecisionNotify {
		t.Fatalf("downgraded event decision = %q, want notify", events[0].Decision)
	}
	if events[0].Context["guardrail_reason"] != guardrailReasonNewLicense {
		t.Fatalf("event context = %#v, want guardrail reason", events[0].Context)
	}
}

func TestRiskGuardrailPreventsInvalidAutoRestrictionForInactiveLicense(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	if _, err := s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("status = ?", model.StatusRevoked).Where("id = ?", lic.ID).Exec(ctx); err != nil {
		t.Fatalf("revoke license: %v", err)
	}
	lic.Status = model.StatusRevoked

	rs := newTestRiskService(t, s)
	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeEnforce, []risk.Rule{{
		RuleKey:    "license.verify_fail_burst",
		Conditions: risk.Condition{Field: "failed_verifications", Op: "gte", Value: 1},
		Actions:    []string{risk.ActionBlockVerify},
	}})
	if err := rs.RefreshCache(ctx); err != nil {
		t.Fatalf("refresh policy cache: %v", err)
	}
	seedFailedRiskMetrics(t, s, lic.ID, 1)

	if err := rs.Enforce(ctx, riskRequest(lic, risk.OperationVerify, "203.0.113.41")); err != nil {
		t.Fatalf("inactive license guardrail should fail open, got %v", err)
	}
	var restrictions int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_restrictions
		WHERE subject_type = 'license' AND subject_id = ? AND source = 'rule'`, lic.ID).Scan(ctx, &restrictions); err != nil {
		t.Fatalf("count restrictions: %v", err)
	}
	if restrictions != 0 {
		t.Fatalf("inactive license received %d automatic restrictions", restrictions)
	}
}

func TestRiskEscalationPersistsTierAndClampsAutomaticRestriction(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)

	rs := newTestRiskService(t, s)
	upsertGuardrail(t, s, rs, model.RiskGuardrail{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, ProtectInactive: true,
		NewLicenseProtectionMinutes: 0, MaxAutoDurationMinutes: 2, AllowManualOverride: true,
	})
	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeEnforce, []risk.Rule{{
		RuleKey:    "license.verify_fail_burst",
		Conditions: risk.Condition{Field: "failed_verifications", Op: "gte", Value: 1},
		Actions:    []string{risk.ActionNotify},
		Escalation: &risk.Escalation{Enabled: true, ResetAfter: "1h", Tiers: []risk.EscalationTier{
			{At: 1, Actions: []string{risk.ActionNotify, risk.ActionThrottle}, Duration: "1h"},
			{At: 2, Actions: []string{risk.ActionBlockVerify}, Duration: "1h"},
		}},
	}})
	if err := rs.RefreshCache(ctx); err != nil {
		t.Fatalf("refresh policy cache: %v", err)
	}
	seedFailedRiskMetrics(t, s, lic.ID, 1)

	firstErr := rs.Enforce(ctx, riskRequest(lic, risk.OperationVerify, "203.0.113.42"))
	var appErr *apperr.AppError
	if !errors.As(firstErr, &appErr) || appErr.Code != "RISK_THROTTLED" {
		t.Fatalf("first ladder response = %v, want RISK_THROTTLED", firstErr)
	}
	var first model.RiskRestriction
	if err := s.DB.NewSelect().Model(&first).
		Where("subject_type = 'license' AND subject_id = ? AND source = 'rule' AND status = 'active'", lic.ID).
		OrderExpr("created_at DESC").Limit(1).Scan(ctx); err != nil {
		t.Fatalf("load first restriction: %v", err)
	}
	if first.Action != risk.ActionThrottle {
		t.Fatalf("first restriction action = %q, want throttle", first.Action)
	}
	if ttl := time.Until(first.ExpiresAt); ttl > 2*time.Minute+5*time.Second || ttl < time.Minute {
		t.Fatalf("first restriction ttl = %v, want clamped near 2m", ttl)
	}
	var state model.RiskEscalationState
	if err := s.DB.NewSelect().Model(&state).
		Where("subject_type = 'license' AND subject_id = ? AND rule_key = 'license.verify_fail_burst' AND operation = 'verify'", lic.ID).
		Scan(ctx, &state); err != nil {
		t.Fatalf("load escalation state: %v", err)
	}
	if state.Tier != 1 || state.ViolationCount != 1 {
		t.Fatalf("first escalation state = %+v, want tier 1 count 1", state)
	}
	if _, err := s.RevokeRiskRestriction(ctx, first.ID, "test", "advance ladder"); err != nil {
		t.Fatalf("revoke first restriction: %v", err)
	}

	secondErr := rs.Enforce(ctx, riskRequest(lic, risk.OperationVerify, "203.0.113.42"))
	if !errors.As(secondErr, &appErr) || appErr.Code != "LICENSE_RESTRICTED" {
		t.Fatalf("second ladder response = %v, want LICENSE_RESTRICTED", secondErr)
	}
	if err := s.DB.NewSelect().Model(&state).
		Where("subject_type = 'license' AND subject_id = ? AND rule_key = 'license.verify_fail_burst' AND operation = 'verify'", lic.ID).
		Scan(ctx, &state); err != nil {
		t.Fatalf("reload escalation state: %v", err)
	}
	if state.Tier != 2 || state.ViolationCount != 2 {
		t.Fatalf("second escalation state = %+v, want tier 2 count 2", state)
	}
	var transitionCount int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_escalation_transitions
		WHERE subject_type = 'license' AND subject_id = ? AND rule_key = 'license.verify_fail_burst'
		  AND operation = 'verify'`, lic.ID).Scan(ctx, &transitionCount); err != nil {
		t.Fatalf("count transitions: %v", err)
	}
	if transitionCount < 2 {
		t.Fatalf("transition count = %d, want at least 2", transitionCount)
	}

	previous, err := s.ResetRiskEscalation(ctx, risk.SubjectLicense, lic.ID, "license.verify_fail_burst", risk.OperationVerify)
	if err != nil {
		t.Fatalf("reset escalation: %v", err)
	}
	if previous.Tier != 2 || previous.ViolationCount != 2 {
		t.Fatalf("reset returned %+v", previous)
	}
	var remaining int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_escalation_states
		WHERE subject_type = 'license' AND subject_id = ? AND rule_key = 'license.verify_fail_burst' AND operation = 'verify'`,
		lic.ID).Scan(ctx, &remaining); err != nil {
		t.Fatalf("count remaining states: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("reset left %d state rows", remaining)
	}
}

func TestRiskEscalationObserveModeNeverPersistsRestriction(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	rs := newTestRiskService(t, s)
	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeAlert, []risk.Rule{{
		RuleKey:    "license.verify_fail_burst",
		Conditions: risk.Condition{Field: "failed_verifications", Op: "gte", Value: 1},
		Actions:    []string{risk.ActionNotify},
		Escalation: &risk.Escalation{Enabled: true, ResetAfter: "1h", Tiers: []risk.EscalationTier{
			{At: 1, Actions: []string{risk.ActionBlockVerify}, Duration: "1h"},
		}},
	}})
	if err := rs.RefreshCache(ctx); err != nil {
		t.Fatalf("refresh risk cache: %v", err)
	}
	seedFailedRiskMetrics(t, s, lic.ID, 1)
	if err := rs.Enforce(ctx, riskRequest(lic, risk.OperationVerify, "203.0.113.43")); err != nil {
		t.Fatalf("alert policy should never force, got %v", err)
	}
	var restrictions int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_restrictions
		WHERE subject_type = 'license' AND subject_id = ?`, lic.ID).Scan(ctx, &restrictions); err != nil {
		t.Fatalf("count restrictions: %v", err)
	}
	if restrictions != 0 {
		t.Fatalf("alert escalation created %d restrictions", restrictions)
	}
}

func TestEnsureRiskRestrictionIsIdempotent(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	base := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: "idempotent-" + now.Format("150405.000000"),
		Action: risk.ActionBlockVerify, Reason: "test", Source: "rule",
		ExpiresAt: now.Add(time.Hour),
	}
	first, created, err := s.EnsureRiskRestriction(ctx, base)
	if err != nil || !created {
		t.Fatalf("first ensure = %+v created=%v err=%v", first, created, err)
	}
	second := &model.RiskRestriction{
		SubjectType: base.SubjectType, SubjectID: base.SubjectID,
		Action: base.Action, Reason: "other", Source: "rule",
		ExpiresAt: now.Add(2 * time.Hour),
	}
	got, created, err := s.EnsureRiskRestriction(ctx, second)
	if err != nil || created || got.ID != first.ID {
		t.Fatalf("second ensure = %+v created=%v err=%v, want existing %s", got, created, err, first.ID)
	}
}
