package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

var (
	ErrRiskGuardrailNotFound  = errors.New("risk guardrail not found")
	ErrRiskEscalationNotFound = errors.New("risk escalation state not found")
)

// ListRiskGuardrails returns configured rows in broad-to-narrow order.
// A non-empty productID limits plan/license scopes to that product while
// retaining system and product rows.
func (s *Store) ListRiskGuardrails(ctx context.Context, productID string) ([]*model.RiskGuardrail, error) {
	q := s.DB.NewSelect().Model((*model.RiskGuardrail)(nil))
	if productID != "" {
		q = q.Where(`(risk_guardrail.scope_type = 'system'
			OR (risk_guardrail.scope_type = 'product' AND risk_guardrail.scope_id = ?)
			OR (risk_guardrail.scope_type = 'plan' AND EXISTS (
				SELECT 1 FROM plans p WHERE p.id = risk_guardrail.scope_id AND p.product_id = ?
			))
			OR (risk_guardrail.scope_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = risk_guardrail.scope_id AND l.product_id = ?
			)))`, productID, productID, productID)
	}
	var out []*model.RiskGuardrail
	err := q.OrderExpr(`CASE risk_guardrail.scope_type
		WHEN 'system' THEN 0 WHEN 'product' THEN 1 WHEN 'plan' THEN 2 ELSE 3 END,
		risk_guardrail.scope_id ASC`).Scan(ctx, &out)
	return ensureSlice(out), err
}

func (s *Store) FindRiskGuardrail(ctx context.Context, scopeType, scopeID string) (*model.RiskGuardrail, error) {
	var g model.RiskGuardrail
	err := s.DB.NewSelect().Model(&g).
		Where("scope_type = ? AND scope_id = ?", scopeType, scopeID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskGuardrailNotFound
	}
	return &g, err
}

func (s *Store) UpsertRiskGuardrail(ctx context.Context, g *model.RiskGuardrail) (*model.RiskGuardrail, error) {
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	g.UpdatedAt = now
	var out model.RiskGuardrail
	err := s.DB.NewRaw(`INSERT INTO risk_guardrails
		(scope_type, scope_id, protect_inactive, new_license_protection_minutes,
		 max_auto_duration_minutes, allow_manual_override, updated_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scope_type, scope_id) DO UPDATE SET
			protect_inactive = EXCLUDED.protect_inactive,
			new_license_protection_minutes = EXCLUDED.new_license_protection_minutes,
			max_auto_duration_minutes = EXCLUDED.max_auto_duration_minutes,
			allow_manual_override = EXCLUDED.allow_manual_override,
			updated_by = EXCLUDED.updated_by,
			updated_at = EXCLUDED.updated_at
		RETURNING scope_type, scope_id, protect_inactive,
			new_license_protection_minutes, max_auto_duration_minutes,
			allow_manual_override, updated_by, created_at, updated_at`,
		g.ScopeType, g.ScopeID, g.ProtectInactive, g.NewLicenseProtectionMinutes,
		g.MaxAutoDurationMinutes, g.AllowManualOverride, g.UpdatedBy, g.CreatedAt, g.UpdatedAt,
	).Scan(ctx, &out)
	return &out, err
}

func (s *Store) DeleteRiskGuardrail(ctx context.Context, scopeType, scopeID string) error {
	res, err := s.DB.NewDelete().Model((*model.RiskGuardrail)(nil)).
		Where("scope_type = ? AND scope_id = ?", scopeType, scopeID).Exec(ctx)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRiskGuardrailNotFound
	}
	return nil
}

// RiskLicenseEligibility is the lifecycle snapshot used only to decide
// whether a new automatic restriction is meaningful. It never writes
// license state.
type RiskLicenseEligibility struct {
	LicenseID        string     `bun:"license_id"`
	ProductID        string     `bun:"product_id"`
	PlanID           string     `bun:"plan_id"`
	Status           string     `bun:"status"`
	CreatedAt        time.Time  `bun:"created_at"`
	ValidUntil       *time.Time `bun:"valid_until"`
	FirstActivatedAt *time.Time `bun:"first_activated_at"`
}

func (s *Store) RiskLicenseEligibility(ctx context.Context, licenseID string) (*RiskLicenseEligibility, error) {
	var out RiskLicenseEligibility
	err := s.DB.NewRaw(`SELECT l.id AS license_id, l.product_id, l.plan_id, l.status,
		l.created_at, l.valid_until,
		LEAST(
			(SELECT MIN(a.created_at) FROM activations a WHERE a.license_id = l.id),
			(SELECT MIN(ds.activated_at) FROM device_seats ds WHERE ds.license_id = l.id)
		) AS first_activated_at
		FROM licenses l WHERE l.id = ?`, licenseID).Scan(ctx, &out)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	return &out, err
}

// RiskEscalationFilter scopes the admin escalation-state listing.
type RiskEscalationFilter struct {
	SubjectType string
	SubjectID   string
	RuleKey     string
	Operation   string
	ProductID   string
	ActiveOnly  bool
	Offset      int
	Limit       int
}

// AdvanceRiskEscalation atomically increments one rule/operation bucket,
// resetting its streak when the quiet period has elapsed.
func (s *Store) AdvanceRiskEscalation(ctx context.Context, subjectType, subjectID, ruleKey, operation, policyID, policyVersionID string, resetAfter time.Duration, now time.Time) (*model.RiskEscalationState, error) {
	if resetAfter < time.Minute {
		resetAfter = time.Minute
	}
	resetAt := now.Add(resetAfter)
	var out model.RiskEscalationState
	err := s.DB.NewRaw(`INSERT INTO risk_escalation_states
		(subject_type, subject_id, rule_key, operation, policy_id, policy_version_id,
		 tier, violation_count, window_started_at, last_triggered_at, reset_at,
		 last_decision, last_action, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, 'observe', 'observe', ?)
		ON CONFLICT (subject_type, subject_id, rule_key, operation) DO UPDATE SET
			violation_count = CASE
				WHEN risk_escalation_states.reset_at <= EXCLUDED.last_triggered_at THEN 1
				ELSE risk_escalation_states.violation_count + 1 END,
			window_started_at = CASE
				WHEN risk_escalation_states.reset_at <= EXCLUDED.last_triggered_at THEN EXCLUDED.window_started_at
				ELSE risk_escalation_states.window_started_at END,
			tier = CASE
				WHEN risk_escalation_states.reset_at <= EXCLUDED.last_triggered_at THEN 1
				ELSE risk_escalation_states.tier END,
			active_restriction_id = CASE
				WHEN risk_escalation_states.reset_at <= EXCLUDED.last_triggered_at THEN ''
				ELSE risk_escalation_states.active_restriction_id END,
			active_until = CASE
				WHEN risk_escalation_states.reset_at <= EXCLUDED.last_triggered_at THEN NULL
				ELSE risk_escalation_states.active_until END,
			policy_id = EXCLUDED.policy_id,
			policy_version_id = EXCLUDED.policy_version_id,
			last_triggered_at = EXCLUDED.last_triggered_at,
			reset_at = EXCLUDED.reset_at,
			updated_at = EXCLUDED.updated_at
		RETURNING subject_type, subject_id, rule_key, operation, policy_id,
			policy_version_id, tier, violation_count, window_started_at,
			last_triggered_at, reset_at, last_decision, last_action,
			active_restriction_id, active_until, updated_at`,
		subjectType, subjectID, ruleKey, operation, policyID, policyVersionID,
		now, now, resetAt, now).Scan(ctx, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) UpdateRiskEscalationOutcome(ctx context.Context, state *model.RiskEscalationState) error {
	state.UpdatedAt = time.Now().UTC()
	_, err := s.DB.NewUpdate().Model(state).
		Column("tier", "last_decision", "last_action", "active_restriction_id", "active_until", "updated_at").
		WherePK().Exec(ctx)
	return err
}

func (s *Store) RecordRiskEscalationTransition(ctx context.Context, t *model.RiskEscalationTransition) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	_, err := s.DB.NewInsert().Model(t).Exec(ctx)
	return err
}

func (s *Store) ListRiskEscalations(ctx context.Context, f RiskEscalationFilter) ([]*model.RiskEscalationState, int, error) {
	q := s.DB.NewSelect().Model((*model.RiskEscalationState)(nil))
	if f.ActiveOnly {
		q = q.Where("risk_escalation_state.reset_at > now()")
	}
	if f.SubjectType != "" {
		q = q.Where("risk_escalation_state.subject_type = ?", f.SubjectType)
	}
	if f.SubjectID != "" {
		q = q.Where("risk_escalation_state.subject_id = ?", f.SubjectID)
	}
	if f.RuleKey != "" {
		q = q.Where("risk_escalation_state.rule_key = ?", f.RuleKey)
	}
	if f.Operation != "" {
		q = q.Where("risk_escalation_state.operation = ?", f.Operation)
	}
	if f.ProductID != "" {
		q = q.Where(`(
			(risk_escalation_state.subject_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = risk_escalation_state.subject_id AND l.product_id = ?
			))
			OR (risk_escalation_state.subject_type = 'device'
				AND split_part(risk_escalation_state.subject_id, ':', 1) = ?)
			OR (risk_escalation_state.subject_type = 'ip' AND EXISTS (
				SELECT 1 FROM risk_events e
				WHERE e.ip_address = risk_escalation_state.subject_id AND e.product_id = ?
			))
		)`, f.ProductID, f.ProductID, f.ProductID)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.RiskEscalationState
	err = q.OrderExpr("risk_escalation_state.last_triggered_at DESC, risk_escalation_state.subject_id ASC").
		Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	return ensureSlice(out), total, err
}

// ResetRiskEscalation deletes one reconstructible state row and returns
// the value it replaced. Active restrictions are revoked separately so
// resetting counters never silently weakens an already-running hold.
func (s *Store) ResetRiskEscalation(ctx context.Context, subjectType, subjectID, ruleKey, operation string) (*model.RiskEscalationState, error) {
	var out model.RiskEscalationState
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		err := tx.NewSelect().Model(&out).
			Where("subject_type = ? AND subject_id = ? AND rule_key = ? AND operation = ?",
				subjectType, subjectID, ruleKey, operation).
			For("UPDATE").Scan(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRiskEscalationNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.NewDelete().Model((*model.RiskEscalationState)(nil)).
			Where("subject_type = ? AND subject_id = ? AND rule_key = ? AND operation = ?",
				subjectType, subjectID, ruleKey, operation).Exec(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) DeleteExpiredRiskEscalations(ctx context.Context) (int64, error) {
	res, err := s.DB.NewDelete().Model((*model.RiskEscalationState)(nil)).
		Where("reset_at <= now()").Exec(ctx)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RiskEscalationSummary is the compact reporting block used by the
// admin overview. Dismissal ratio is an outcome proxy, not a claim of
// precision, and is labelled accordingly in the UI.
type RiskEscalationSummary struct {
	ActiveStates            int64   `json:"active_states"`
	Transitions24h          int64   `json:"transitions_24h"`
	GuardrailDowngrades24h  int64   `json:"guardrail_downgrades_24h"`
	GuardrailDowngradeRate  float64 `json:"guardrail_downgrade_rate"`
	AutoRestrictions24h     int64   `json:"auto_restrictions_24h"`
	ActiveAutoRestrictions  int64   `json:"active_auto_restrictions"`
	RevokedAutoRestrictions int64   `json:"revoked_auto_restrictions"`
	ClosedEvents7d          int64   `json:"closed_events_7d"`
	DismissedEvents7d       int64   `json:"dismissed_events_7d"`
	DismissalRate           float64 `json:"dismissal_rate"`
}

func (s *Store) RiskEscalationSummary(ctx context.Context, productID string) (*RiskEscalationSummary, error) {
	out := &RiskEscalationSummary{}
	stateFilter, stateArgs := "", []any{}
	transitionFilter, transitionArgs := "", []any{}
	restrictionFilter, restrictionArgs := "", []any{}
	eventFilter, eventArgs := "", []any{}
	if productID != "" {
		stateFilter = ` AND (
			(subject_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = subject_id AND l.product_id = ?
			))
			OR (subject_type = 'device' AND split_part(subject_id, ':', 1) = ?)
			OR (subject_type = 'ip' AND EXISTS (
				SELECT 1 FROM risk_events e WHERE e.ip_address = subject_id AND e.product_id = ?
			))
		)`
		stateArgs = append(stateArgs, productID, productID, productID)
		transitionFilter = ` AND (
			(subject_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = subject_id AND l.product_id = ?
			))
			OR (subject_type = 'device' AND split_part(subject_id, ':', 1) = ?)
			OR (subject_type = 'ip' AND EXISTS (
				SELECT 1 FROM risk_events e WHERE e.ip_address = subject_id AND e.product_id = ?
			))
		)`
		transitionArgs = append(transitionArgs, productID, productID, productID)
		restrictionFilter = ` AND (
			(subject_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = subject_id AND l.product_id = ?
			))
			OR (subject_type = 'device' AND split_part(subject_id, ':', 1) = ?)
			OR (subject_type = 'activation' AND EXISTS (
				SELECT 1 FROM activations a JOIN licenses l ON l.id = a.license_id
				WHERE a.id = subject_id AND l.product_id = ?
			))
		)`
		restrictionArgs = append(restrictionArgs, productID, productID, productID)
		eventFilter = " AND product_id = ?"
		eventArgs = append(eventArgs, productID)
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_escalation_states
		WHERE reset_at > now()`+stateFilter, stateArgs...).Scan(ctx, &out.ActiveStates); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_escalation_transitions
		WHERE created_at >= now() - interval '24 hours'`+transitionFilter, transitionArgs...).Scan(ctx, &out.Transitions24h); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_escalation_transitions
		WHERE created_at >= now() - interval '24 hours' AND guardrail_applied`+transitionFilter, transitionArgs...).Scan(ctx, &out.GuardrailDowngrades24h); err != nil {
		return nil, err
	}
	if out.Transitions24h > 0 {
		out.GuardrailDowngradeRate = float64(out.GuardrailDowngrades24h) / float64(out.Transitions24h)
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_restrictions
		WHERE source = 'rule' AND created_at >= now() - interval '24 hours'`+restrictionFilter, restrictionArgs...).Scan(ctx, &out.AutoRestrictions24h); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_restrictions
		WHERE source = 'rule' AND status = 'active' AND expires_at > now()`+restrictionFilter, restrictionArgs...).Scan(ctx, &out.ActiveAutoRestrictions); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_restrictions
		WHERE source = 'rule' AND status = 'revoked'`+restrictionFilter, restrictionArgs...).Scan(ctx, &out.RevokedAutoRestrictions); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_events
		WHERE status IN ('resolved','dismissed') AND updated_at >= now() - interval '7 days'`+eventFilter, eventArgs...).Scan(ctx, &out.ClosedEvents7d); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_events
		WHERE status = 'dismissed' AND updated_at >= now() - interval '7 days'`+eventFilter, eventArgs...).Scan(ctx, &out.DismissedEvents7d); err != nil {
		return nil, err
	}
	if out.ClosedEvents7d > 0 {
		out.DismissalRate = float64(out.DismissedEvents7d) / float64(out.ClosedEvents7d)
	}
	return out, nil
}
