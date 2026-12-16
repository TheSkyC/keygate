package store

import (
	"context"
	"time"
)

// RiskOperationsReport is an aggregate-only view of risk operations for
// one product or the whole deployment. It deliberately carries no IP,
// device reference, license identifier or evidence text.
type RiskOperationsReport struct {
	Range   RiskReportRange        `json:"range"`
	Summary RiskOperationsSummary  `json:"summary"`
	Tiers   []RiskTierDistribution `json:"tiers"`
}

type RiskReportRange struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// RiskOperationsSummary separates observed outcomes from policy inputs.
// Recovery and dismissal values are outcome proxies, not precision or
// proof of a false positive.
type RiskOperationsSummary struct {
	EscalationTransitions            int64   `json:"escalation_transitions"`
	EscalationGuardrailDowngrades    int64   `json:"escalation_guardrail_downgrades"`
	EscalationGuardrailDowngradeRate float64 `json:"escalation_guardrail_downgrade_rate"`

	AutoRestrictionsCreated     int64   `json:"auto_restrictions_created"`
	AutoRestrictionsExpired     int64   `json:"auto_restrictions_expired"`
	AutoRestrictionsRevoked     int64   `json:"auto_restrictions_revoked"`
	AutoRestrictionsActive      int64   `json:"auto_restrictions_active"`
	AutoRestrictionsRecovered   int64   `json:"auto_restrictions_recovered"`
	AutoRestrictionRecoveryRate float64 `json:"auto_restriction_recovery_rate"`

	EventsCreated      int64   `json:"events_created"`
	EventsOpen         int64   `json:"events_open"`
	EventsAcknowledged int64   `json:"events_acknowledged"`
	EventsResolved     int64   `json:"events_resolved"`
	EventsDismissed    int64   `json:"events_dismissed"`
	EventsTriaged      int64   `json:"events_triaged"`
	EventsClosed       int64   `json:"events_closed"`
	EventTriageRate    float64 `json:"event_triage_rate"`
	EventDismissalRate float64 `json:"event_dismissal_rate"`

	CasesOpened        int64   `json:"cases_opened"`
	CasesAssigned      int64   `json:"cases_assigned"`
	CasesOpen          int64   `json:"cases_open"`
	CasesInvestigating int64   `json:"cases_investigating"`
	CasesClosed        int64   `json:"cases_closed"`
	CaseAssignmentRate float64 `json:"case_assignment_rate"`
	CaseClosureRate    float64 `json:"case_closure_rate"`
}

type RiskTierDistribution struct {
	Tier                int   `json:"tier"`
	Transitions         int64 `json:"transitions"`
	GuardrailDowngrades int64 `json:"guardrail_downgrades"`
}

// RiskOperationsReport aggregates only metadata and lifecycle outcomes.
// Event and case outcomes are cohort metrics: denominator rows are those
// opened in [from, to), and their current status reflects the outcome as
// of the report time. Restrictions are counted only when source='rule'.
func (s *Store) RiskOperationsReport(ctx context.Context, productID string, from, to time.Time) (*RiskOperationsReport, error) {
	from, to = from.UTC(), to.UTC()
	if _, err := s.ExpireRiskRestrictions(ctx); err != nil {
		return nil, err
	}
	out := &RiskOperationsReport{
		Range: RiskReportRange{From: from, To: to},
		Tiers: []RiskTierDistribution{},
	}

	transitionFilter, transitionArgs := riskTransitionProductFilter(productID)
	transitionArgs = append([]any{from, to}, transitionArgs...)
	var transitions struct {
		Total      int64 `bun:"total"`
		Downgrades int64 `bun:"downgrades"`
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) AS total,
		COUNT(*) FILTER (WHERE t.guardrail_applied) AS downgrades
		FROM risk_escalation_transitions t
		WHERE t.created_at >= ? AND t.created_at < ?`+transitionFilter,
		transitionArgs...).Scan(ctx, &transitions); err != nil {
		return nil, err
	}
	out.Summary.EscalationTransitions = transitions.Total
	out.Summary.EscalationGuardrailDowngrades = transitions.Downgrades
	out.Summary.EscalationGuardrailDowngradeRate = riskReportRate(transitions.Downgrades, transitions.Total)

	tierFilter, tierArgs := riskTransitionProductFilter(productID)
	if err := s.DB.NewRaw(`SELECT t.to_tier AS tier, COUNT(*) AS transitions,
		COUNT(*) FILTER (WHERE t.guardrail_applied) AS guardrail_downgrades
		FROM risk_escalation_transitions t
		WHERE t.created_at >= ? AND t.created_at < ?`+tierFilter+`
		GROUP BY t.to_tier ORDER BY t.to_tier ASC`,
		append([]any{from, to}, tierArgs...)...).Scan(ctx, &out.Tiers); err != nil {
		return nil, err
	}

	restrictionFilter, restrictionArgs := riskRestrictionProductFilter(productID)
	var restrictions struct {
		Created int64 `bun:"created"`
		Expired int64 `bun:"expired"`
		Revoked int64 `bun:"revoked"`
		Active  int64 `bun:"active"`
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) AS created,
		COUNT(*) FILTER (WHERE r.status = 'expired') AS expired,
		COUNT(*) FILTER (WHERE r.status = 'revoked') AS revoked,
		COUNT(*) FILTER (WHERE r.status = 'active' AND r.expires_at > now()) AS active
		FROM risk_restrictions r
		WHERE r.source = 'rule' AND r.created_at >= ? AND r.created_at < ?`+restrictionFilter,
		append([]any{from, to}, restrictionArgs...)...).Scan(ctx, &restrictions); err != nil {
		return nil, err
	}
	out.Summary.AutoRestrictionsCreated = restrictions.Created
	out.Summary.AutoRestrictionsExpired = restrictions.Expired
	out.Summary.AutoRestrictionsRevoked = restrictions.Revoked
	out.Summary.AutoRestrictionsActive = restrictions.Active
	out.Summary.AutoRestrictionsRecovered = restrictions.Expired + restrictions.Revoked
	out.Summary.AutoRestrictionRecoveryRate = riskReportRate(out.Summary.AutoRestrictionsRecovered, restrictions.Created)

	eventFilter, eventArgs := riskReportProductFilter("e", productID)
	var events struct {
		Created      int64 `bun:"created"`
		Open         int64 `bun:"open"`
		Acknowledged int64 `bun:"acknowledged"`
		Resolved     int64 `bun:"resolved"`
		Dismissed    int64 `bun:"dismissed"`
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) AS created,
		COUNT(*) FILTER (WHERE e.status = 'open') AS open,
		COUNT(*) FILTER (WHERE e.status = 'acknowledged') AS acknowledged,
		COUNT(*) FILTER (WHERE e.status = 'resolved') AS resolved,
		COUNT(*) FILTER (WHERE e.status = 'dismissed') AS dismissed
		FROM risk_events e
		WHERE e.created_at >= ? AND e.created_at < ?`+eventFilter,
		append([]any{from, to}, eventArgs...)...).Scan(ctx, &events); err != nil {
		return nil, err
	}
	out.Summary.EventsCreated = events.Created
	out.Summary.EventsOpen = events.Open
	out.Summary.EventsAcknowledged = events.Acknowledged
	out.Summary.EventsResolved = events.Resolved
	out.Summary.EventsDismissed = events.Dismissed
	out.Summary.EventsTriaged = events.Acknowledged + events.Resolved + events.Dismissed
	out.Summary.EventsClosed = events.Resolved + events.Dismissed
	out.Summary.EventTriageRate = riskReportRate(out.Summary.EventsTriaged, events.Created)
	out.Summary.EventDismissalRate = riskReportRate(events.Dismissed, out.Summary.EventsClosed)

	caseFilter, caseArgs := riskReportProductFilter("c", productID)
	var cases struct {
		Opened        int64 `bun:"opened"`
		Assigned      int64 `bun:"assigned"`
		Open          int64 `bun:"open"`
		Investigating int64 `bun:"investigating"`
		Closed        int64 `bun:"closed"`
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) AS opened,
		COUNT(*) FILTER (WHERE c.assignee_user_id <> '') AS assigned,
		COUNT(*) FILTER (WHERE c.status = 'open') AS open,
		COUNT(*) FILTER (WHERE c.status = 'investigating') AS investigating,
		COUNT(*) FILTER (WHERE c.status = 'closed') AS closed
		FROM risk_cases c
		WHERE c.opened_at >= ? AND c.opened_at < ?`+caseFilter,
		append([]any{from, to}, caseArgs...)...).Scan(ctx, &cases); err != nil {
		return nil, err
	}
	out.Summary.CasesOpened = cases.Opened
	out.Summary.CasesAssigned = cases.Assigned
	out.Summary.CasesOpen = cases.Open
	out.Summary.CasesInvestigating = cases.Investigating
	out.Summary.CasesClosed = cases.Closed
	out.Summary.CaseAssignmentRate = riskReportRate(cases.Assigned, cases.Opened)
	out.Summary.CaseClosureRate = riskReportRate(cases.Closed, cases.Opened)

	if out.Tiers == nil {
		out.Tiers = []RiskTierDistribution{}
	}
	return out, nil
}

func riskTransitionProductFilter(productID string) (string, []any) {
	if productID == "" {
		return "", nil
	}
	return ` AND (
		(t.subject_type = 'license' AND EXISTS (
			SELECT 1 FROM licenses l WHERE l.id = t.subject_id AND l.product_id = ?
		))
		OR (t.subject_type = 'device' AND split_part(t.subject_id, ':', 1) = ?)
		OR (t.subject_type = 'ip' AND EXISTS (
			SELECT 1 FROM risk_events e WHERE e.ip_address = t.subject_id AND e.product_id = ?
		))
	)`, []any{productID, productID, productID}
}

func riskRestrictionProductFilter(productID string) (string, []any) {
	if productID == "" {
		return "", nil
	}
	return ` AND (
		(r.subject_type = 'license' AND EXISTS (
			SELECT 1 FROM licenses l WHERE l.id = r.subject_id AND l.product_id = ?
		))
		OR (r.subject_type = 'device' AND split_part(r.subject_id, ':', 1) = ?)
		OR (r.subject_type = 'activation' AND EXISTS (
			SELECT 1 FROM activations a JOIN licenses l ON l.id = a.license_id
			WHERE a.id = r.subject_id AND l.product_id = ?
		))
	)`, []any{productID, productID, productID}
}

func riskReportProductFilter(alias, productID string) (string, []any) {
	if productID == "" {
		return "", nil
	}
	return " AND " + alias + ".product_id = ?", []any{productID}
}

func riskReportRate(numerator, denominator int64) float64 {
	if denominator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}
