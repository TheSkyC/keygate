package handler

import (
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

func reportNumber(t *testing.T, data map[string]any, key string) float64 {
	t.Helper()
	value, ok := data[key].(float64)
	if !ok {
		t.Fatalf("report %s = %T %#v, want number", key, data[key], data[key])
	}
	return value
}

func assertReportNumber(t *testing.T, data map[string]any, key string, want float64) {
	t.Helper()
	got := reportNumber(t, data, key)
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("report %s = %v, want %v", key, got, want)
	}
}

func seedReportEvent(t *testing.T, f *apiFixture, id, productID, licenseID, ip, status string, createdAt time.Time) {
	t.Helper()
	now := time.Now().UTC()
	ev := &model.RiskEvent{
		ID: id, LicenseID: licenseID, ProductID: productID, IPAddress: ip,
		RuleKey: "license.verify_fail_burst", Category: "failure", Severity: risk.SeverityHigh,
		Status: status, Decision: risk.DecisionObserve, ScoreDelta: 10,
		ReasonCode: "report-test", Context: map[string]any{}, DedupeKey: "report:" + id,
		Occurrences: 1, FirstSeenAt: createdAt, LastSeenAt: createdAt, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
	switch status {
	case "acknowledged":
		ev.AcknowledgedBy = "report-admin"
		ev.AcknowledgedAt = &now
	case "resolved", "dismissed":
		ev.ResolvedBy = "report-admin"
		ev.ResolvedAt = &now
	}
	if _, err := f.s.DB.NewInsert().Model(ev).Exec(f.ctx); err != nil {
		t.Fatalf("seed report event %s: %v", id, err)
	}
}

func seedReportCase(t *testing.T, f *apiFixture, id, productID, status, assignee string, openedAt time.Time) {
	t.Helper()
	c := &model.RiskCase{
		ID: id, ProductID: productID, SubjectType: risk.SubjectLicense, SubjectID: f.licA.ID,
		Title: "report case", Severity: risk.SeverityHigh, Status: status,
		AssigneeUserID: assignee, OpenedAt: openedAt, UpdatedAt: openedAt,
	}
	if status == "closed" {
		c.ClosedAt = &openedAt
	}
	if _, err := f.s.DB.NewInsert().Model(c).Exec(f.ctx); err != nil {
		t.Fatalf("seed report case %s: %v", id, err)
	}
}

func seedReportRestriction(t *testing.T, f *apiFixture, id, subjectID, status string, createdAt time.Time) {
	t.Helper()
	starts := createdAt.Add(-time.Hour)
	expires := createdAt.Add(time.Hour)
	var revokedAt any
	if status == "expired" {
		expires = createdAt.Add(-time.Minute)
	}
	if status == "revoked" {
		revokedAt = createdAt
	}
	if _, err := f.s.DB.NewRaw(`INSERT INTO risk_restrictions
		(id, subject_type, subject_id, action, reason, source, starts_at, expires_at, status, created_at, updated_at, revoked_at)
		VALUES (?, 'license', ?, 'throttle', 'report-test', 'rule', ?, ?, ?, ?, ?, ?)`,
		id, subjectID, starts, expires, status, createdAt, createdAt, revokedAt).Exec(f.ctx); err != nil {
		t.Fatalf("seed report restriction %s: %v", id, err)
	}
}

func seedReportTransition(t *testing.T, f *apiFixture, id, subjectType, subjectID string, tier int, guardrail bool, createdAt time.Time) {
	t.Helper()
	tr := &model.RiskEscalationTransition{
		ID: id, SubjectType: subjectType, SubjectID: subjectID,
		RuleKey: "license.verify_fail_burst", Operation: risk.OperationVerify,
		FromTier: 0, ToTier: tier, ViolationCount: int64(tier),
		Decision: risk.DecisionNotify, Action: risk.ActionNotify,
		GuardrailApplied: guardrail, CreatedAt: createdAt,
	}
	if _, err := f.s.DB.NewInsert().Model(tr).Exec(f.ctx); err != nil {
		t.Fatalf("seed report transition %s: %v", id, err)
	}
}

func TestRiskOperationsReportAggregatesAndIsolatesProducts(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	now := time.Now().UTC()
	from := now.Add(-24 * time.Hour)
	to := now.Add(24 * time.Hour)
	ipA := fmt.Sprintf("2001:db8::a%x", now.UnixNano())
	ipB := fmt.Sprintf("2001:db8::b%x", now.UnixNano())
	id := func(name string) string { return "report-" + f.suffix + "-" + name }

	// Four in-range events for product A plus one for B and one out-of-range A.
	seedReportEvent(t, f, id("ev-open"), f.prodA.ID, f.licA.ID, ipA, "open", now)
	seedReportEvent(t, f, id("ev-ack"), f.prodA.ID, f.licA.ID, "", "acknowledged", now)
	seedReportEvent(t, f, id("ev-resolved"), f.prodA.ID, f.licA.ID, "", "resolved", now)
	seedReportEvent(t, f, id("ev-dismissed"), f.prodA.ID, f.licA.ID, "", "dismissed", now)
	seedReportEvent(t, f, id("ev-b"), f.prodB.ID, f.licB.ID, ipB, "dismissed", now)
	seedReportEvent(t, f, id("ev-old"), f.prodA.ID, f.licA.ID, "", "resolved", from.Add(-time.Hour))

	seedReportCase(t, f, id("case-closed"), f.prodA.ID, "closed", "operator-1", now)
	seedReportCase(t, f, id("case-open"), f.prodA.ID, "open", "", now)
	seedReportCase(t, f, id("case-b"), f.prodB.ID, "closed", "operator-1", now)

	seedReportRestriction(t, f, id("r-expired"), f.licA.ID, "expired", now)
	seedReportRestriction(t, f, id("r-revoked"), f.licA.ID, "revoked", now)
	seedReportRestriction(t, f, id("r-active"), f.licA.ID, "active", now)
	seedReportRestriction(t, f, id("r-b"), f.licB.ID, "expired", now)

	seedReportTransition(t, f, id("tr-license"), risk.SubjectLicense, f.licA.ID, 1, false, now)
	seedReportTransition(t, f, id("tr-device"), risk.SubjectDevice, f.prodA.ID+":device-a", 2, true, now)
	seedReportTransition(t, f, id("tr-ip-a"), risk.SubjectIP, ipA, 3, false, now)
	seedReportTransition(t, f, id("tr-ip-b"), risk.SubjectIP, ipB, 3, false, now)
	seedReportTransition(t, f, id("tr-b"), risk.SubjectLicense, f.licB.ID, 3, false, now)
	seedReportTransition(t, f, id("tr-old"), risk.SubjectLicense, f.licA.ID, 2, false, from.Add(-time.Hour))

	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead}}
	target := fmt.Sprintf("/admin/risk/reports/operations?product_id=%s&from=%s&to=%s",
		f.prodA.ID, from.Format(time.RFC3339), to.Format(time.RFC3339))
	code, out := f.call(h.OperationsReport, http.MethodGet, target, "", boundA)
	if code != http.StatusOK {
		t.Fatalf("operations report = %d %v", code, out)
	}
	data := riskData(t, out)
	summary, ok := data["summary"].(map[string]any)
	if !ok {
		t.Fatalf("report summary = %T %#v", data["summary"], data["summary"])
	}
	assertReportNumber(t, summary, "escalation_transitions", 3)
	assertReportNumber(t, summary, "escalation_guardrail_downgrades", 1)
	assertReportNumber(t, summary, "escalation_guardrail_downgrade_rate", 1.0/3.0)
	assertReportNumber(t, summary, "auto_restrictions_created", 3)
	assertReportNumber(t, summary, "auto_restrictions_expired", 1)
	assertReportNumber(t, summary, "auto_restrictions_revoked", 1)
	assertReportNumber(t, summary, "auto_restrictions_active", 1)
	assertReportNumber(t, summary, "auto_restrictions_recovered", 2)
	assertReportNumber(t, summary, "auto_restriction_recovery_rate", 2.0/3.0)
	assertReportNumber(t, summary, "events_created", 4)
	assertReportNumber(t, summary, "events_open", 1)
	assertReportNumber(t, summary, "events_acknowledged", 1)
	assertReportNumber(t, summary, "events_resolved", 1)
	assertReportNumber(t, summary, "events_dismissed", 1)
	assertReportNumber(t, summary, "events_triaged", 3)
	assertReportNumber(t, summary, "events_closed", 2)
	assertReportNumber(t, summary, "event_triage_rate", 0.75)
	assertReportNumber(t, summary, "event_dismissal_rate", 0.5)
	assertReportNumber(t, summary, "cases_opened", 2)
	assertReportNumber(t, summary, "cases_assigned", 1)
	assertReportNumber(t, summary, "cases_open", 1)
	assertReportNumber(t, summary, "cases_closed", 1)
	assertReportNumber(t, summary, "case_assignment_rate", 0.5)
	assertReportNumber(t, summary, "case_closure_rate", 0.5)

	tiers, ok := data["tiers"].([]any)
	if !ok || len(tiers) != 3 {
		t.Fatalf("report tiers = %#v, want 3 tiers", data["tiers"])
	}
	for i, want := range []struct {
		tier, transitions, downgrades float64
	}{{1, 1, 0}, {2, 1, 1}, {3, 1, 0}} {
		row, ok := tiers[i].(map[string]any)
		if !ok {
			t.Fatalf("tier %d = %T", i, tiers[i])
		}
		assertReportNumber(t, row, "tier", want.tier)
		assertReportNumber(t, row, "transitions", want.transitions)
		assertReportNumber(t, row, "guardrail_downgrades", want.downgrades)
	}

	code, out = f.call(h.OperationsReport, http.MethodGet,
		fmt.Sprintf("/admin/risk/reports/operations?product_id=%s", f.prodB.ID), "", boundA)
	if code != http.StatusForbidden || errCode(out) != "PRODUCT_SCOPE_MISMATCH" {
		t.Fatalf("cross-product report = %d %v, want 403 PRODUCT_SCOPE_MISMATCH", code, out)
	}
}

func TestRiskOperationsReportEmptyArraysAndValidation(t *testing.T) {
	f := newAPIFixture(t)
	h := newRiskHandlerForTest(f)
	boundA := &model.APIKey{ProductID: f.prodA.ID, Scopes: []string{model.ScopeRiskRead}}

	code, out := f.call(h.OperationsReport, http.MethodGet, "/admin/risk/reports/operations", "", boundA)
	if code != http.StatusOK {
		t.Fatalf("empty operations report = %d %v", code, out)
	}
	data := riskData(t, out)
	tiers, ok := data["tiers"].([]any)
	if !ok || len(tiers) != 0 {
		t.Fatalf("empty report tiers = %T %#v, want empty array", data["tiers"], data["tiers"])
	}

	for _, tc := range []struct {
		query string
		code  string
	}{
		{query: "from=not-a-date", code: "INVALID_TIME"},
		{query: "from=2026-01-02&to=2026-01-01", code: "RISK_REPORT_INVALID_RANGE"},
		{query: "from=2025-01-01&to=2026-12-31", code: "RISK_REPORT_RANGE_TOO_LARGE"},
	} {
		code, out := f.call(h.OperationsReport, http.MethodGet, "/admin/risk/reports/operations?"+tc.query, "", boundA)
		if code != http.StatusBadRequest || errCode(out) != tc.code {
			t.Fatalf("report query %q = %d %v, want 400 %s", tc.query, code, out, tc.code)
		}
	}
}

func TestParseRiskReportBoundary(t *testing.T) {
	if got, ok := parseRiskReportBoundary("2026-12-16", false); !ok ||
		got.Format(time.RFC3339) != "2026-12-16T00:00:00Z" {
		t.Fatalf("date-only start = %v, %v", got, ok)
	}
	if got, ok := parseRiskReportBoundary("2026-12-16", true); !ok ||
		got.Format(time.RFC3339) != "2026-12-17T00:00:00Z" {
		t.Fatalf("date-only end = %v, %v", got, ok)
	}
	if got, ok := parseRiskReportBoundary("2026-12-16T10:30:00+08:00", false); !ok ||
		got.Format(time.RFC3339) != "2026-12-16T02:30:00Z" {
		t.Fatalf("RFC3339 boundary = %v, %v", got, ok)
	}
}
