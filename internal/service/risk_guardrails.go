package service

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
)

const (
	guardrailReasonInactive               = "license_inactive"
	guardrailReasonNewLicense             = "new_license_protection"
	guardrailReasonOverrideOff            = "manual_override_disabled"
	guardrailReasonStateUnavailable       = "escalation_state_unavailable"
	guardrailReasonRestrictionUnavailable = "auto_restriction_unavailable"
)

// DefaultRiskGuardrail is the safe built-in baseline used when no row is
// configured at any scope. It never enables automatic blocking by itself.
func DefaultRiskGuardrail() model.RiskGuardrail {
	return model.RiskGuardrail{
		ScopeType:                   risk.ScopeSystem,
		ProtectInactive:             true,
		NewLicenseProtectionMinutes: 0,
		MaxAutoDurationMinutes:      7 * 24 * 60,
		AllowManualOverride:         true,
	}
}

func (s *RiskService) effectiveRiskGuardrail(productID, planID, licenseID string) model.RiskGuardrail {
	out := DefaultRiskGuardrail()
	if s == nil {
		return out
	}
	s.cacheMu.RLock()
	rows := append([]*model.RiskGuardrail(nil), s.cache.guardrails...)
	s.cacheMu.RUnlock()
	apply := func(scopeType, scopeID string) {
		for _, row := range rows {
			if row == nil || row.ScopeType != scopeType || row.ScopeID != scopeID {
				continue
			}
			out = *row
			return
		}
	}
	apply(risk.ScopeSystem, "")
	if productID != "" {
		apply(risk.ScopeProduct, productID)
	}
	if planID != "" {
		apply(risk.ScopePlan, planID)
	}
	if licenseID != "" {
		apply(risk.ScopeLicense, licenseID)
	}
	return out
}

type riskEligibility struct {
	Status           string
	ValidUntil       *time.Time
	CreatedAt        time.Time
	FirstActivatedAt *time.Time
}

func eligibilityFromRequest(req RiskCheckRequest) *riskEligibility {
	e := &riskEligibility{
		Status:           strings.TrimSpace(req.LicenseStatus),
		ValidUntil:       req.LicenseValidUntil,
		CreatedAt:        req.LicenseCreated,
		FirstActivatedAt: req.LicenseFirstActivatedAt,
	}
	if e.Status == "" && e.ValidUntil == nil && e.CreatedAt.IsZero() && e.FirstActivatedAt == nil {
		return nil
	}
	return e
}

func eligibilityFromStore(e *store.RiskLicenseEligibility) *riskEligibility {
	if e == nil {
		return nil
	}
	return &riskEligibility{
		Status:           e.Status,
		ValidUntil:       e.ValidUntil,
		CreatedAt:        e.CreatedAt,
		FirstActivatedAt: e.FirstActivatedAt,
	}
}

func licenseLifecycleUsable(status string, validUntil *time.Time, now time.Time) bool {
	status = strings.TrimSpace(status)
	if status == "" {
		// Unknown state is not proof of inactivity. Dynamic risk must
		// fail open when it cannot establish the lifecycle state.
		return true
	}
	if validUntil != nil && !validUntil.After(now) {
		return false
	}
	switch status {
	case model.StatusActive, model.StatusTrialing, model.StatusPastDue:
		return true
	case model.StatusCanceled:
		return validUntil != nil && validUntil.After(now)
	case model.StatusExpired, model.StatusRevoked, model.StatusSuspended:
		return false
	default:
		return false
	}
}

func guardrailBlocks(g model.RiskGuardrail, e *riskEligibility, now time.Time) (bool, string) {
	if e == nil {
		return false, ""
	}
	if g.ProtectInactive && !licenseLifecycleUsable(e.Status, e.ValidUntil, now) {
		return true, guardrailReasonInactive
	}
	if g.NewLicenseProtectionMinutes > 0 {
		start := e.CreatedAt
		if e.FirstActivatedAt != nil && !e.FirstActivatedAt.IsZero() {
			start = *e.FirstActivatedAt
		}
		if start.IsZero() || now.Sub(start) < time.Duration(g.NewLicenseProtectionMinutes)*time.Minute {
			return true, guardrailReasonNewLicense
		}
	}
	return false, ""
}

// ManualRestrictionGuardrailResult lets the admin handler distinguish
// an ordinary block from a deliberate, audited override.
type ManualRestrictionGuardrailResult struct {
	Guardrail    model.RiskGuardrail `json:"guardrail"`
	Blocked      bool                `json:"blocked"`
	Allowed      bool                `json:"allowed"`
	OverrideUsed bool                `json:"override_used"`
	Reason       string              `json:"reason,omitempty"`
}

// CheckManualRestriction applies lifecycle/protection guardrails to a
// manual restriction. An explicit override is accepted only when the
// effective scope permits it; handlers persist the override flag and
// audit the caller's reason.
func (s *RiskService) CheckManualRestriction(ctx context.Context, subjectType, subjectID string, override bool) (*ManualRestrictionGuardrailResult, error) {
	if s == nil || !s.enabled || s.store == nil {
		return &ManualRestrictionGuardrailResult{Guardrail: DefaultRiskGuardrail(), Allowed: true}, nil
	}
	s.ensureCache(ctx)
	g := DefaultRiskGuardrail()
	var (
		blocked bool
		reason  string
	)
	switch subjectType {
	case risk.SubjectLicense:
		elig, err := s.store.RiskLicenseEligibility(ctx, subjectID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		if err != nil {
			return nil, err
		}
		g = s.effectiveRiskGuardrail(elig.ProductID, elig.PlanID, elig.LicenseID)
		blocked, reason = guardrailBlocks(g, eligibilityFromStore(elig), time.Now().UTC())
	case risk.SubjectIP:
		g = s.effectiveRiskGuardrail("", "", "")
	case risk.SubjectDevice:
		productID := ""
		if prefix, _, ok := strings.Cut(subjectID, ":"); ok {
			productID = prefix
		}
		g = s.effectiveRiskGuardrail(productID, "", "")
	}
	out := &ManualRestrictionGuardrailResult{Guardrail: g, Blocked: blocked, Reason: reason}
	if !blocked {
		out.Allowed = true
		return out, nil
	}
	if !override {
		return out, nil
	}
	if !g.AllowManualOverride {
		out.Reason = guardrailReasonOverrideOff
		return out, nil
	}
	out.Allowed = true
	out.OverrideUsed = true
	return out, nil
}

type riskMatchResponse struct {
	RawDecision        string
	EscalationTier     int
	ViolationCount     int64
	ResetAt            *time.Time
	GuardrailApplied   bool
	GuardrailReason    string
	RestrictionID      string
	RestrictionCreated bool
}

func riskMatchResponseKey(m risk.RuleMatch) string {
	return m.Rule.Rule.RuleKey + "|" + m.Rule.PolicyVersionID
}

func primaryRiskAction(actions []string) string {
	best, rank := risk.ActionObserve, 0
	for _, action := range actions {
		r := 0
		switch action {
		case risk.ActionBlockActivation, risk.ActionBlockSeatClaim, risk.ActionBlockVerify, risk.ActionBlockDownload:
			r = 5
		case risk.ActionRequireReview:
			r = 4
		case risk.ActionThrottle:
			r = 3
		case risk.ActionNotify:
			r = 2
		case risk.ActionObserve:
			r = 1
		}
		if r > rank {
			best, rank = action, r
		}
	}
	return best
}

// escalationBucket keeps each ladder isolated to the subject the rule is
// about. A request can carry a license, IP and device at the same time;
// counting every rule under the license would let one entry point exhaust
// another entry point's ladder.
func escalationBucket(req RiskCheckRequest, subjectType string) (string, string) {
	switch subjectType {
	case risk.SubjectLicense, risk.SubjectActivation:
		if req.LicenseID != "" {
			return risk.SubjectLicense, req.LicenseID
		}
	case risk.SubjectDevice:
		if req.ProductID != "" && req.DeviceRef != "" {
			return risk.SubjectDevice, req.ProductID + ":" + req.DeviceRef
		}
	case risk.SubjectIP:
		if req.IPAddress != "" {
			return risk.SubjectIP, req.IPAddress
		}
	default:
		// Custom rules may name any supported subject. Fall back to the
		// narrowest present identity, without treating IP as a device.
		if req.LicenseID != "" {
			return risk.SubjectLicense, req.LicenseID
		}
		if req.ProductID != "" && req.DeviceRef != "" {
			return risk.SubjectDevice, req.ProductID + ":" + req.DeviceRef
		}
		if req.IPAddress != "" {
			return risk.SubjectIP, req.IPAddress
		}
	}
	return "", ""
}

func autoRestrictionSubject(req RiskCheckRequest, match risk.RuleMatch) (string, string, bool) {
	switch match.Rule.Rule.Subject {
	case risk.SubjectLicense:
		return risk.SubjectLicense, req.LicenseID, req.LicenseID != ""
	case risk.SubjectIP:
		// IP restrictions are deployment-wide. Only a system-scoped
		// rule may create one; narrower policies still apply to the
		// current request but cannot broaden into cross-product holds.
		if req.IPAddress == "" || match.Rule.ScopeType != risk.ScopeSystem {
			return "", "", false
		}
		return risk.SubjectIP, req.IPAddress, true
	case risk.SubjectDevice:
		if req.ProductID == "" || req.DeviceRef == "" {
			return "", "", false
		}
		return risk.SubjectDevice, req.ProductID + ":" + req.DeviceRef, true
	case risk.SubjectActivation:
		// Activation subject IDs are not present in every public call;
		// fall back to the licence-scoped hold when available.
		return risk.SubjectLicense, req.LicenseID, req.LicenseID != ""
	default:
		return risk.SubjectLicense, req.LicenseID, req.LicenseID != ""
	}
}

func clampAutoDuration(d time.Duration, g model.RiskGuardrail) time.Duration {
	if d < time.Minute {
		d = time.Minute
	}
	maxMinutes := g.MaxAutoDurationMinutes
	if maxMinutes <= 0 {
		maxMinutes = DefaultRiskGuardrail().MaxAutoDurationMinutes
	}
	if max := time.Duration(maxMinutes) * time.Minute; d > max {
		d = max
	}
	return d
}

func parseRuleDuration(raw string, fallback time.Duration) time.Duration {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d < time.Minute {
		return fallback
	}
	return d
}

func (s *RiskService) eligibilityForRequest(ctx context.Context, req RiskCheckRequest, g model.RiskGuardrail) *riskEligibility {
	e := eligibilityFromRequest(req)
	if req.LicenseID == "" {
		return e
	}
	if e != nil && e.Status != "" && (g.NewLicenseProtectionMinutes <= 0 || !e.CreatedAt.IsZero() || e.FirstActivatedAt != nil) {
		// When licence creation time is present, guardrails can evaluate
		// without another query. First-activation time still wins when
		// protection is enabled and we can cheaply resolve it.
		if g.NewLicenseProtectionMinutes <= 0 {
			return e
		}
	}
	stored, err := s.store.RiskLicenseEligibility(ctx, req.LicenseID)
	if err == nil {
		return eligibilityFromStore(stored)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return e
	}
	s.logger.Warn("risk guardrail eligibility lookup failed; using request snapshot", "error", err)
	return e
}

// applyRiskResponseLadder mutates each rule match to its effective
// response after guardrails, progressive escalation and durable auto
// restrictions. Every mutation stays fail-open on unavailable dynamic
// state and never changes a licence lifecycle column.
func (s *RiskService) applyRiskResponseLadder(ctx context.Context, req RiskCheckRequest, result *risk.EvaluationResult, g model.RiskGuardrail, now time.Time) map[string]riskMatchResponse {
	if result == nil || len(result.Matches) == 0 {
		return map[string]riskMatchResponse{}
	}
	elig := s.eligibilityForRequest(ctx, req, g)
	details := make(map[string]riskMatchResponse, len(result.Matches))
	for i := range result.Matches {
		match := &result.Matches[i]
		rule := match.Rule.Rule
		rawDecision := match.Decision
		effectiveDecision := match.Decision
		effectiveActions := match.Actions
		duration := parseRuleDuration(rule.Cooldown, 30*time.Minute)
		detail := riskMatchResponse{RawDecision: rawDecision}
		var state *model.RiskEscalationState
		toTier := 0
		if rule.Escalation != nil && rule.Escalation.Enabled {
			bucketType, bucketID := escalationBucket(req, rule.Subject)
			if bucketType != "" {
				resetAfter := parseRuleDuration(rule.Escalation.ResetAfter, 24*time.Hour)
				var err error
				state, err = s.store.AdvanceRiskEscalation(ctx, bucketType, bucketID, rule.RuleKey, req.Operation,
					match.Rule.PolicyID, match.Rule.PolicyVersionID, resetAfter, now)
				if err != nil {
					s.logger.Warn("risk escalation state unavailable; downgrading to notify", "rule", rule.RuleKey, "error", err)
					effectiveDecision, effectiveActions = risk.DecisionNotify, []string{risk.ActionNotify}
					detail.GuardrailApplied = true
					detail.GuardrailReason = guardrailReasonStateUnavailable
				} else {
					tier, tierNumber, ok := risk.ActiveEscalationTier(rule.Escalation, state.ViolationCount)
					toTier = tierNumber
					detail.EscalationTier = tierNumber
					detail.ViolationCount = state.ViolationCount
					resetAt := state.ResetAt
					detail.ResetAt = &resetAt
					if ok {
						effectiveDecision, effectiveActions = risk.ResolveActions(match.Rule.Mode, tier.Actions, req.Operation)
						duration = parseRuleDuration(tier.Duration, duration)
					}
				}
			}
		} else if match.Rule.Mode != risk.ModeEnforce {
			// Observe and alert policies always retain their non-forcing outcome.
			effectiveDecision, effectiveActions = match.Decision, match.Actions
		}

		if risk.DecisionRank(effectiveDecision) > risk.DecisionRank(risk.DecisionNotify) {
			blocked, reason := guardrailBlocks(g, elig, now)
			if blocked {
				effectiveDecision, effectiveActions = risk.DecisionNotify, []string{risk.ActionNotify}
				detail.GuardrailApplied = true
				detail.GuardrailReason = reason
			} else if action := primaryRiskAction(effectiveActions); risk.IsRestrictionAction(action) {
				if subjectType, subjectID, ok := autoRestrictionSubject(req, *match); ok {
					expiresAt := now.Add(clampAutoDuration(duration, g))
					reasonText := "risk rule " + rule.RuleKey
					if toTier > 0 {
						reasonText += " tier " + strconv.Itoa(toTier)
					}
					r := &model.RiskRestriction{
						ID: uuid.NewString(), SubjectType: subjectType, SubjectID: subjectID,
						Action: action, Reason: reasonText, Source: "rule",
						PolicyID: match.Rule.PolicyID, PolicyVersionID: match.Rule.PolicyVersionID,
						StartsAt: now, ExpiresAt: expiresAt, Status: "active", CreatedBy: "risk-engine",
					}
					ensured, created, err := s.store.EnsureRiskRestriction(ctx, r)
					if err != nil {
						s.logger.Warn("automatic risk restriction persistence failed; downgrading to notify", "rule", rule.RuleKey, "error", err)
						effectiveDecision, effectiveActions = risk.DecisionNotify, []string{risk.ActionNotify}
						detail.GuardrailApplied = true
						detail.GuardrailReason = guardrailReasonRestrictionUnavailable
					} else {
						detail.RestrictionID = ensured.ID
						detail.RestrictionCreated = created
						if state != nil {
							state.ActiveRestrictionID = ensured.ID
							until := ensured.ExpiresAt
							state.ActiveUntil = &until
						}
					}
				}
			}
		}

		match.Decision = effectiveDecision
		match.Actions = effectiveActions
		detailKey := riskMatchResponseKey(*match)
		details[detailKey] = detail

		if state != nil {
			fromTier := state.Tier
			if state.ViolationCount <= 1 {
				fromTier = 0
			}
			state.Tier = max(1, toTier)
			state.LastDecision = effectiveDecision
			state.LastAction = primaryRiskAction(effectiveActions)
			if err := s.store.UpdateRiskEscalationOutcome(ctx, state); err != nil {
				s.logger.Warn("risk escalation outcome update failed", "rule", rule.RuleKey, "error", err)
			}
			if state.ViolationCount <= 1 || fromTier != state.Tier || detail.GuardrailApplied {
				transition := &model.RiskEscalationTransition{
					ID: uuid.NewString(), SubjectType: state.SubjectType, SubjectID: state.SubjectID,
					RuleKey: state.RuleKey, Operation: state.Operation, FromTier: fromTier, ToTier: state.Tier,
					ViolationCount: state.ViolationCount, Decision: effectiveDecision,
					Action: primaryRiskAction(effectiveActions), GuardrailApplied: detail.GuardrailApplied,
					PolicyID: match.Rule.PolicyID, PolicyVersionID: match.Rule.PolicyVersionID,
					Reason: detail.GuardrailReason,
				}
				if err := s.store.RecordRiskEscalationTransition(ctx, transition); err != nil {
					s.logger.Warn("risk escalation transition record failed", "rule", rule.RuleKey, "error", err)
				}
			}
		}
	}

	rebuildRiskEvaluation(result)
	return details
}

func rebuildRiskEvaluation(result *risk.EvaluationResult) {
	decision := risk.DecisionObserve
	actions := []string{}
	reason := ""
	for _, match := range result.Matches {
		if risk.DecisionRank(match.Decision) > risk.DecisionRank(decision) {
			decision = match.Decision
		}
		for _, action := range match.Actions {
			seen := false
			for _, existing := range actions {
				if existing == action {
					seen = true
					break
				}
			}
			if !seen {
				actions = append(actions, action)
			}
		}
		if reason == "" && match.Reason != "" {
			reason = match.Reason
		}
	}
	result.Decision = decision
	result.Actions = actions
	if result.Reason == "" {
		result.Reason = reason
	}
}

// EffectiveGuardrail exposes the resolved cache value to the admin UI.
// It is read-only and does not mutate any persisted configuration.
func (s *RiskService) EffectiveGuardrail(ctx context.Context, productID, planID, licenseID string) model.RiskGuardrail {
	if s == nil {
		return DefaultRiskGuardrail()
	}
	s.ensureCache(ctx)
	return s.effectiveRiskGuardrail(productID, planID, licenseID)
}
