package risk

import (
	"fmt"
	"math"
	"reflect"
	"strings"
)

// MetricsByWindow is the normalized context for each window named by
// rules (5m, 15m, 1h, 24h, 7d). Windows absent from the map evaluate as
// no-match rather than failing the whole request.
type MetricsByWindow map[string]map[string]any

// EvaluateRules applies effective rules in stable order and returns the
// strongest disposition. It never executes an action; service code maps
// Decision/Actions to HTTP behavior.
func EvaluateRules(effective []EffectiveRule, windows MetricsByWindow, operation string, trustedEgress, sharedNetwork bool, licenseAgeMinutes int) EvaluationResult {
	result := EvaluationResult{Decision: DecisionObserve, Actions: []string{}}
	for _, er := range effective {
		if er.Rule.TrustedEgressExempt && trustedEgress {
			continue
		}
		if !IsValidMode(er.Mode) {
			continue
		}
		metrics := windows[er.Rule.Window]
		if metrics == nil {
			metrics = map[string]any{}
		}
		context := make(map[string]any, len(metrics)+3)
		for k, v := range metrics {
			context[k] = v
		}
		if strings.HasPrefix(er.Rule.RuleKey, "custom.") {
			if own, ok := metrics[er.Rule.RuleKey].(map[string]any); ok {
				for k, v := range own {
					context[k] = v
				}
			}
		}
		context["is_trusted_egress"] = trustedEgress
		context["is_shared_network"] = sharedNetwork
		if _, ok := context["license_age_minutes"]; !ok {
			context["license_age_minutes"] = licenseAgeMinutes
		}
		if !EvaluateCondition(er.Rule.Conditions, context) {
			continue
		}
		decision, actions := dispositionFor(er, operation)
		match := RuleMatch{
			Rule: er, Decision: decision, Actions: actions,
			ScoreDelta: er.Rule.ScoreDelta, Reason: "rule:" + er.Rule.RuleKey,
		}
		result.Matches = append(result.Matches, match)
		if DecisionRank(decision) > DecisionRank(result.Decision) {
			result.Decision = decision
		}
		result.Actions = appendUnique(result.Actions, actions...)
		result.ScoreDelta += match.ScoreDelta
		if result.Reason == "" {
			result.Reason = match.Reason
		}
	}
	if result.Decision == "" {
		result.Decision = DecisionObserve
	}
	if result.ScoreDelta > 100 {
		result.ScoreDelta = 100
	}
	return result
}

func dispositionFor(er EffectiveRule, operation string) (string, []string) {
	return ResolveActions(er.Mode, er.Rule.Actions, operation)
}

// ResolveActions maps an action list through a policy mode. Observe and
// alert policies never escalate into enforcement; enforce policies apply
// only actions that govern the current operation.
func ResolveActions(mode string, actions []string, operation string) (string, []string) {
	switch mode {
	case ModeObserve:
		return DecisionObserve, []string{ActionObserve}
	case ModeAlert:
		return DecisionNotify, []string{ActionNotify}
	case ModeEnforce:
		applied := make([]string, 0, len(actions))
		decision := DecisionObserve
		for _, action := range actions {
			if action == ActionCreateEvent || action == ActionObserve {
				continue
			}
			if action == ActionNotify {
				applied = appendUnique(applied, action)
				if DecisionRank(DecisionNotify) > DecisionRank(decision) {
					decision = DecisionNotify
				}
				continue
			}
			if !ActionApplies(action, operation) {
				continue
			}
			applied = appendUnique(applied, action)
			switch action {
			case ActionThrottle:
				if DecisionRank(DecisionThrottle) > DecisionRank(decision) {
					decision = DecisionThrottle
				}
			case ActionRequireReview:
				if DecisionRank(DecisionRequireReview) > DecisionRank(decision) {
					decision = DecisionRequireReview
				}
			case ActionBlockActivation, ActionBlockSeatClaim, ActionBlockVerify, ActionBlockDownload:
				decision = DecisionBlock
			}
		}
		if len(applied) == 0 {
			return DecisionObserve, []string{}
		}
		return decision, applied
	default:
		return DecisionObserve, []string{}
	}
}

// ActiveEscalationTier selects the strongest threshold reached by count.
// The tier number is one-based and kept even when a cumulative counter
// has exceeded the final threshold.
func ActiveEscalationTier(e *Escalation, count int64) (EscalationTier, int, bool) {
	if e == nil || !e.Enabled || count < 1 {
		return EscalationTier{}, 0, false
	}
	var selected EscalationTier
	tier := 0
	for i, candidate := range e.Tiers {
		if int64(candidate.At) > count {
			break
		}
		selected, tier = candidate, i+1
	}
	return selected, tier, tier > 0
}

// IsRestrictionAction reports whether an action is durable enough to be
// represented as a time-bounded risk restriction.
func IsRestrictionAction(action string) bool {
	switch action {
	case ActionThrottle, ActionRequireReview, ActionBlockActivation,
		ActionBlockSeatClaim, ActionBlockVerify, ActionBlockDownload:
		return true
	default:
		return false
	}
}

// EvaluateCondition evaluates a validated condition tree against one
// window's context. Missing fields do not match.
func EvaluateCondition(c Condition, metrics map[string]any) bool {
	hasAll := len(c.All) > 0
	hasAny := len(c.Any) > 0
	if hasAll {
		for _, child := range c.All {
			if !EvaluateCondition(child, metrics) {
				return false
			}
		}
		return true
	}
	if hasAny {
		for _, child := range c.Any {
			if EvaluateCondition(child, metrics) {
				return true
			}
		}
		return false
	}
	actual, ok := metrics[c.Field]
	if !ok || actual == nil {
		return false
	}
	switch c.Op {
	case "eq":
		return equalScalar(actual, c.Value)
	case "neq":
		return !equalScalar(actual, c.Value)
	case "gt", "gte", "lt", "lte":
		a, aok := toFloat(actual)
		b, bok := toFloat(c.Value)
		if !aok || !bok {
			return false
		}
		switch c.Op {
		case "gt":
			return a > b
		case "gte":
			return a >= b
		case "lt":
			return a < b
		default:
			return a <= b
		}
	case "in", "not_in":
		vals, ok := toSlice(c.Value)
		if !ok {
			return false
		}
		found := false
		for _, v := range vals {
			if equalScalar(actual, v) {
				found = true
				break
			}
		}
		if c.Op == "in" {
			return found
		}
		return !found
	default:
		return false
	}
}

func equalScalar(a, b any) bool {
	if af, ok := toFloat(a); ok {
		if bf, ok := toFloat(b); ok {
			return math.Abs(af-bf) < 1e-9
		}
		return false
	}
	if as, ok := a.(string); ok {
		bs, bok := b.(string)
		return bok && as == bs
	}
	if ab, ok := a.(bool); ok {
		bb, bok := b.(bool)
		return bok && ab == bb
	}
	return reflect.DeepEqual(a, b)
}

func appendUnique(dst []string, values ...string) []string {
	for _, v := range values {
		seen := false
		for _, existing := range dst {
			if existing == v {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, v)
		}
	}
	return dst
}

// Describe returns a compact admin-only explanation of one match.
func (m RuleMatch) Describe() string {
	if m.Reason != "" {
		return m.Reason
	}
	return fmt.Sprintf("rule:%s", m.Rule.Rule.RuleKey)
}
