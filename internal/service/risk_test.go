package service

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/geoip"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
)

func newTestRiskService(t *testing.T, s *store.Store) *RiskService {
	t.Helper()
	rs := NewRiskService(RiskServiceConfig{
		Store: s, Logger: slog.Default(), Enabled: true,
		DefaultMode: risk.ModeObserve, DecisionSampleRate: 0,
		HalfLife: 24 * time.Hour, RefreshInterval: time.Hour,
	})
	if err := rs.RefreshCache(context.Background()); err != nil {
		t.Fatalf("refresh risk cache: %v", err)
	}
	return rs
}

func createRiskPolicyFixture(t *testing.T, s *store.Store, scopeType, scopeID, mode string, rules []risk.Rule) *model.RiskPolicy {
	t.Helper()
	normalized, err := risk.NormalizeAndValidateRules(rules)
	if err != nil {
		t.Fatalf("normalize rules: %v", err)
	}
	p := &model.RiskPolicy{
		Name: "test-risk-policy", ScopeType: scopeType, ScopeID: scopeID,
		Enabled: true, Priority: 10, CreatedBy: "test",
	}
	v := &model.RiskPolicyVersion{Mode: mode, Rules: normalized, CreatedBy: "test"}
	if err := s.CreateRiskPolicy(context.Background(), p, v); err != nil {
		t.Fatalf("create risk policy: %v", err)
	}
	return p
}

func seedLicenseIPSummary(t *testing.T, s *store.Store, licenseID, ip string) {
	t.Helper()
	if err := s.RecordLicenseIPUsage(context.Background(), store.LicenseIPUsageInput{
		LicenseID: licenseID, Action: model.IPActionVerify, Outcome: model.IPOutcomeAllowed,
		IPAddress: ip, RecordEvent: false,
	}); err != nil {
		t.Fatalf("seed license IP summary: %v", err)
	}
}

func TestRiskObserveModeRecordsEventWithoutBlocking(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	seedLicenseIPSummary(t, s, lic.ID, "203.0.113.10")

	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeObserve, []risk.Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: risk.Condition{Field: "distinct_ips", Op: "gte", Value: 1},
		ScoreDelta: 20, Actions: []string{risk.ActionBlockActivation, risk.ActionNotify},
	}})
	rs := newTestRiskService(t, s)
	svc, _ := newDeviceSeatService(t, s)
	svc.SetRisk(rs)

	res, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "observe-machine", IdentifierType: "device",
		IPAddress: "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("observe mode should not block activation: %v", err)
	}
	if res.Status != "activated" {
		t.Fatalf("activation status = %q, want activated", res.Status)
	}
	events, total, err := s.ListRiskEvents(ctx, store.RiskEventFilter{LicenseID: lic.ID, Limit: 10})
	if err != nil {
		t.Fatalf("list risk events: %v", err)
	}
	if total != 1 || len(events) != 1 || events[0].Decision != risk.DecisionObserve {
		t.Fatalf("risk events = total %d %+v, want one observe event", total, events)
	}
}

func TestRiskEnforceBlocksActivationAndHandlesRestrictionLifecycle(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	seedLicenseIPSummary(t, s, lic.ID, "203.0.113.20")

	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeEnforce, []risk.Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: risk.Condition{Field: "distinct_ips", Op: "gte", Value: 1},
		ScoreDelta: 50, Actions: []string{risk.ActionBlockActivation},
	}})
	rs := newTestRiskService(t, s)
	svc, _ := newDeviceSeatService(t, s)
	svc.SetRisk(rs)

	_, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "blocked-machine", IdentifierType: "device",
		IPAddress: "203.0.113.20",
	})
	requireAppCode(t, err, 403, "LICENSE_RESTRICTED")

	// Enforcement persists a bounded automatic restriction. Revoke it
	// before checking policy disablement so the assertion is about the
	// policy cache, not the durable hold.
	var auto model.RiskRestriction
	if err := s.DB.NewSelect().Model(&auto).
		Where("subject_type = ? AND subject_id = ? AND source = 'rule' AND status = 'active'",
			risk.SubjectLicense, lic.ID).
		OrderExpr("created_at DESC").Limit(1).Scan(ctx); err != nil {
		t.Fatalf("load automatic restriction: %v", err)
	}
	if auto.Action != risk.ActionBlockActivation || !auto.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("automatic restriction = %+v", auto)
	}
	if _, err := s.RevokeRiskRestriction(ctx, auto.ID, "test", "clear automatic hold"); err != nil {
		t.Fatalf("revoke automatic restriction: %v", err)
	}

	// Remove the rule, then activate normally and exercise a manual
	// block_verify restriction plus revocation.
	if err := s.DisableRiskPolicy(ctx, findPolicyID(t, s, lic.ID)); err != nil {
		t.Fatalf("disable policy: %v", err)
	}
	rs.RefreshCache(ctx)
	res, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine", IdentifierType: "device",
		IPAddress: "203.0.113.21",
	})
	if err != nil || res.Status != "activated" {
		t.Fatalf("activation after policy disabled: %+v err %v", res, err)
	}
	now := time.Now().UTC()
	r := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: lic.ID, Action: risk.ActionBlockVerify,
		Reason: "test hold", ExpiresAt: now.Add(time.Hour), CreatedBy: "test",
	}
	if err := s.CreateRiskRestriction(ctx, r); err != nil {
		t.Fatalf("create restriction: %v", err)
	}
	_, err = svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine", IPAddress: "203.0.113.21",
	})
	requireAppCode(t, err, 403, "LICENSE_RESTRICTED")

	if _, err := s.RevokeRiskRestriction(ctx, r.ID, "test", "resolved"); err != nil {
		t.Fatalf("revoke restriction: %v", err)
	}
	if _, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine", IPAddress: "203.0.113.21",
	}); err != nil {
		t.Fatalf("verify after revocation: %v", err)
	}
	// Deactivate must remain exempt from dynamic restrictions.
	if err := svc.Deactivate(ctx, DeactivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "allowed-machine", IPAddress: "203.0.113.21",
	}); err != nil {
		t.Fatalf("deactivate must stay exempt: %v", err)
	}
}

func TestRiskTrustedEgressExemptionAndManualThrottle(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	seedLicenseIPSummary(t, s, lic.ID, "203.0.113.30")

	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeEnforce, []risk.Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: risk.Condition{Field: "distinct_ips", Op: "gte", Value: 1},
		Actions:    []string{risk.ActionBlockActivation}, TrustedEgressExempt: true,
	}})
	expires := time.Now().UTC().Add(time.Hour)
	label := &model.RiskIPLabel{
		ScopeType: risk.ScopeLicense, ScopeID: lic.ID, Label: "trusted_egress",
		CIDR: "203.0.113.0/24", ExpiresAt: &expires, CreatedBy: "test",
	}
	if err := s.CreateRiskIPLabel(ctx, label); err != nil {
		t.Fatalf("create trusted egress label: %v", err)
	}
	rs := newTestRiskService(t, s)
	svc, _ := newDeviceSeatService(t, s)
	svc.SetRisk(rs)
	if _, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "office-machine", IdentifierType: "device",
		IPAddress: "203.0.113.30",
	}); err != nil {
		t.Fatalf("trusted egress should exempt dynamic block: %v", err)
	}

	// Exhaust the activation limit then attach a throttle restriction so
	// the next request is answered with Retry-After details.
	r := &model.RiskRestriction{
		SubjectType: risk.SubjectLicense, SubjectID: lic.ID, Action: risk.ActionThrottle,
		Reason: "test throttle", ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedBy: "test",
	}
	if err := s.CreateRiskRestriction(ctx, r); err != nil {
		t.Fatalf("create throttle: %v", err)
	}
	_, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "office-machine", IPAddress: "203.0.113.30",
	})
	requireAppCode(t, err, 429, "RISK_THROTTLED")
}

func findPolicyID(t *testing.T, s *store.Store, licenseID string) string {
	t.Helper()
	policies, err := s.ListRiskPolicies(context.Background(), "")
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	for _, p := range policies {
		if p.ScopeType == risk.ScopeLicense && p.ScopeID == licenseID {
			return p.ID
		}
	}
	t.Fatalf("policy for license %s not found", licenseID)
	return ""
}

func TestSanitizeRiskWebhookDataStripsSensitiveFields(t *testing.T) {
	in := map[string]any{
		"event_id":        "ev_1",
		"ip_address":      "203.0.113.9",
		"license_key":     "KEY-SECRET",
		"email":           "person@example.com",
		"internal_reason": "private note",
		"nested": map[string]any{
			"subject_id": "203.0.113.9",
			"severity":   "high",
		},
	}
	got := sanitizeRiskWebhookData(in)
	if got["event_id"] != "ev_1" {
		t.Fatalf("event_id = %v, want ev_1", got["event_id"])
	}
	for _, key := range []string{"ip_address", "license_key", "email", "internal_reason"} {
		if _, ok := got[key]; ok {
			t.Fatalf("sensitive key %q survived sanitization: %#v", key, got)
		}
	}
	nested, _ := got["nested"].(map[string]any)
	if _, ok := nested["subject_id"]; ok || nested["severity"] != "high" {
		t.Fatalf("nested sanitization = %#v", nested)
	}
}

type staticGeoProvider struct {
	source  string
	results map[string]geoip.Result
}

func (p staticGeoProvider) Lookup(ip string) (geoip.Result, bool) {
	r, ok := p.results[ip]
	return r, ok
}
func (p staticGeoProvider) Source() string  { return p.source }
func (p staticGeoProvider) Available() bool { return true }

func TestRiskGeoEnrichmentFeedsIPAndLicenseMetrics(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	const usIP, deIP = "203.0.113.31", "203.0.113.32"
	seedLicenseIPSummary(t, s, lic.ID, usIP)
	seedLicenseIPSummary(t, s, lic.ID, deIP)
	if _, err := s.GetRiskIPProfile(ctx, usIP); err != nil {
		t.Fatalf("create US IP profile: %v", err)
	}
	if _, err := s.GetRiskIPProfile(ctx, deIP); err != nil {
		t.Fatalf("create DE IP profile: %v", err)
	}
	provider := staticGeoProvider{
		source: "mmdb:test",
		results: map[string]geoip.Result{
			usIP: {CountryCode: "US", Region: "CA", ASN: "64512", Organization: "Example US", IsHosting: true},
			deIP: {CountryCode: "DE", Region: "BE", ASN: "3320", Organization: "Example DE"},
		},
	}
	rs := NewRiskService(RiskServiceConfig{
		Store: s, Logger: slog.Default(), Enabled: true, DefaultMode: risk.ModeObserve,
		RefreshInterval: time.Hour, Enricher: provider, EnrichmentTTL: 24 * time.Hour,
	})
	rs.enrichProfiles(ctx, []string{usIP, deIP}, 10)

	profile, err := s.GetRiskIPProfile(ctx, usIP)
	if err != nil {
		t.Fatalf("load enriched profile: %v", err)
	}
	if profile.CountryCode != "US" || profile.Region != "CA" || profile.ASN != "64512" ||
		profile.Organization != "Example US" || !profile.IsHosting ||
		profile.ClassificationSource != "mmdb:test" || profile.EnrichedAt == nil {
		t.Fatalf("enriched profile = %+v", profile)
	}

	metrics, err := s.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		IPAddress: usIP, LicenseCreated: lic.CreatedAt,
		Windows: []string{"15m"}, RuleKeys: []string{"network.geo_context", "license.geo_change"},
	})
	if err != nil {
		t.Fatalf("risk metrics: %v", err)
	}
	window := metrics["15m"]
	if window["country_code"] != "US" || window["asn"] != "64512" ||
		window["distinct_countries"] != 2 || window["distinct_regions"] != 2 {
		t.Fatalf("geo metrics = %#v", window)
	}
}

func TestRiskClientVersionSignalsAndObserveRule(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	if _, err := s.DB.NewRaw(`UPDATE products SET minimum_supported_version = '2.0.0' WHERE id = ?`, lic.ProductID).Exec(ctx); err != nil {
		t.Fatalf("set product minimum version: %v", err)
	}
	if _, err := s.DB.NewRaw(`INSERT INTO releases
		(id, product_id, version, channel, status, published_at)
		VALUES (?, ?, '2.5.0', 'stable', 'published', now())`,
		"rel-risk-client-"+lic.ID, lic.ProductID).Exec(ctx); err != nil {
		t.Fatalf("insert published release: %v", err)
	}

	metrics, err := s.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID, ClientVersion: "1.9.0",
		Windows: []string{"15m"}, RuleKeys: []string{"client.outdated_version", "client.unsupported_version"},
	})
	if err != nil {
		t.Fatalf("risk metrics: %v", err)
	}
	window := metrics["15m"]
	if window["client_version"] != "1.9.0" || window["client_version_known"] != true ||
		window["client_outdated"] != true || window["client_below_supported"] != true ||
		window["minimum_supported_version"] != "2.0.0" || window["latest_release_version"] != "2.5.0" {
		t.Fatalf("client version metrics = %#v", window)
	}

	createRiskPolicyFixture(t, s, risk.ScopeLicense, lic.ID, risk.ModeObserve, []risk.Rule{{
		RuleKey: "client.unsupported_version",
		Conditions: risk.Condition{
			Field: "client_below_supported", Op: "eq", Value: true,
		},
		ScoreDelta: 15, Actions: []string{risk.ActionNotify},
	}})
	rs := newTestRiskService(t, s)
	clientCtx := risk.WithClientVersion(ctx, "1.9.0")
	if err := rs.Enforce(clientCtx, RiskCheckRequest{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		Operation: risk.OperationVerify, IPAddress: "203.0.113.41",
	}); err != nil {
		t.Fatalf("observe client version rule must not block: %v", err)
	}
	events, total, err := s.ListRiskEvents(ctx, store.RiskEventFilter{
		LicenseID: lic.ID, RuleKey: "client.unsupported_version", Limit: 10,
	})
	if err != nil {
		t.Fatalf("list client version events: %v", err)
	}
	if total != 1 || len(events) != 1 || events[0].Decision != risk.DecisionObserve {
		t.Fatalf("client version events = total %d %+v", total, events)
	}

	// Missing or malformed versions must leave every comparison false.
	unknown, err := s.RiskMetricsFor(ctx, store.RiskMetricQuery{
		ProductID: lic.ProductID, ClientVersion: "not-a-version",
		Windows: []string{"15m"}, RuleKeys: []string{"client.unsupported_version"},
	})
	if err != nil {
		t.Fatalf("unknown client version metrics: %v", err)
	}
	if window := unknown["15m"]; window["client_version_known"] != false ||
		window["client_below_supported"] != false || window["client_outdated"] != false {
		t.Fatalf("unknown client version should fail open: %#v", window)
	}
}
