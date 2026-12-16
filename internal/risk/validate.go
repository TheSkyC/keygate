package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	MaxRules            = 50
	MaxConditionNodes   = 64
	MaxConditionDepth   = 3
	MaxListValues       = 50
	MaxEscalationTiers  = 8
	maxStringValueRunes = 120
)

// IsValidMode reports whether mode is one of the policy execution modes.
func IsValidMode(mode string) bool {
	return mode == ModeObserve || mode == ModeAlert || mode == ModeEnforce
}

// IsValidSeverity reports whether s is a known severity.
func IsValidSeverity(s string) bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// IsValidScope reports whether a policy/network-label scope is coherent.
func IsValidScope(scopeType, scopeID string) bool {
	switch scopeType {
	case ScopeSystem:
		return scopeID == ""
	case ScopeProduct, ScopePlan, ScopeLicense:
		return strings.TrimSpace(scopeID) != ""
	default:
		return false
	}
}

// ScopeRank orders scopes from broadest to narrowest.
func ScopeRank(scopeType string) int {
	switch scopeType {
	case ScopeSystem:
		return 0
	case ScopeProduct:
		return 1
	case ScopePlan:
		return 2
	case ScopeLicense:
		return 3
	default:
		return -1
	}
}

// NormalizeAndValidateRules validates a policy's rules and fills safe
// defaults. Disabled override rules need no conditions: they only carry
// the rule key and explicit enabled=false.
func NormalizeAndValidateRules(in []Rule) ([]Rule, error) {
	if len(in) > MaxRules {
		return nil, fmt.Errorf("policy has %d rules; maximum is %d", len(in), MaxRules)
	}
	out := make([]Rule, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for i, raw := range in {
		r := raw
		r.RuleKey = strings.TrimSpace(r.RuleKey)
		if r.RuleKey == "" {
			return nil, fmt.Errorf("rules[%d].rule_key is required", i)
		}
		if _, dup := seen[r.RuleKey]; dup {
			return nil, fmt.Errorf("duplicate rule_key %q", r.RuleKey)
		}
		seen[r.RuleKey] = struct{}{}
		def, ok := LookupRule(r.RuleKey)
		if !ok {
			return nil, fmt.Errorf("rules[%d]: unknown rule_key %q", i, r.RuleKey)
		}

		if r.Enabled != nil && !*r.Enabled {
			r.Subject = ""
			r.Window = ""
			r.Conditions = Condition{}
			r.Actions = nil
			r.ScoreDelta = 0
			r.DedupeWindow = ""
			r.Cooldown = ""
			out = append(out, r)
			continue
		}

		r.Subject = strings.TrimSpace(r.Subject)
		if r.Subject == "" {
			r.Subject = def.Subject
		}
		if strings.HasPrefix(r.RuleKey, "custom.") {
			if r.Subject != SubjectLicense && r.Subject != SubjectIP && r.Subject != SubjectDevice {
				return nil, fmt.Errorf("rules[%d].subject must be license, ip, or device", i)
			}
		} else if r.Subject != def.Subject {
			return nil, fmt.Errorf("rules[%d].subject must be %q for %s", i, def.Subject, r.RuleKey)
		}

		r.Window = strings.TrimSpace(r.Window)
		if r.Window == "" {
			r.Window = "15m"
		}
		if !allowedWindows[r.Window] {
			return nil, fmt.Errorf("rules[%d].window must be one of 5m, 15m, 1h, 24h, 7d", i)
		}

		r.Severity = strings.TrimSpace(r.Severity)
		if r.Severity == "" {
			r.Severity = def.Severity
		}
		if !IsValidSeverity(r.Severity) {
			return nil, fmt.Errorf("rules[%d].severity is invalid", i)
		}
		if r.ScoreDelta < 0 || r.ScoreDelta > 100 {
			return nil, fmt.Errorf("rules[%d].score_delta must be between 0 and 100", i)
		}

		if len(r.Actions) == 0 {
			r.Actions = []string{ActionObserve}
		}
		seenActions := make(map[string]struct{}, len(r.Actions))
		actions := make([]string, 0, len(r.Actions))
		for j, action := range r.Actions {
			action = strings.TrimSpace(action)
			if !IsValidAction(action) {
				return nil, fmt.Errorf("rules[%d].actions[%d] is not allowed", i, j)
			}
			if _, dup := seenActions[action]; dup {
				continue
			}
			seenActions[action] = struct{}{}
			actions = append(actions, action)
		}
		r.Actions = actions

		dedupe, err := normalizeDuration(r.DedupeWindow, time.Hour, "dedupe_window")
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		r.DedupeWindow = dedupe
		cooldown, err := normalizeDuration(r.Cooldown, 30*time.Minute, "cooldown")
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		r.Cooldown = cooldown
		esc, err := normalizeEscalation(r.Cooldown, r.Escalation)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].escalation: %w", i, err)
		}
		r.Escalation = esc

		allowed := AllowedFields(def)
		nodes := 0
		if err := validateCondition(r.Conditions, allowed, 1, &nodes, r.RuleKey); err != nil {
			return nil, fmt.Errorf("rules[%d].conditions: %w", i, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func normalizeEscalation(cooldown string, in *Escalation) (*Escalation, error) {
	if in == nil || !in.Enabled {
		return nil, nil
	}
	if len(in.Tiers) == 0 {
		return nil, errors.New("enabled escalation requires at least one tier")
	}
	if len(in.Tiers) > MaxEscalationTiers {
		return nil, fmt.Errorf("at most %d tiers are allowed", MaxEscalationTiers)
	}
	reset, err := normalizeDuration(in.ResetAfter, 24*time.Hour, "reset_after")
	if err != nil {
		return nil, err
	}
	out := &Escalation{Enabled: true, ResetAfter: reset, Tiers: make([]EscalationTier, 0, len(in.Tiers))}
	lastAt := 0
	for i, raw := range in.Tiers {
		at := raw.At
		if at < 1 || at > 1_000_000 {
			return nil, fmt.Errorf("tiers[%d].at must be between 1 and 1000000", i)
		}
		if i == 0 && at != 1 {
			return nil, errors.New("the first tier must trigger at 1")
		}
		if at <= lastAt {
			return nil, errors.New("tier thresholds must be strictly increasing")
		}
		lastAt = at
		if len(raw.Actions) == 0 {
			return nil, fmt.Errorf("tiers[%d].actions is required", i)
		}
		actions := make([]string, 0, len(raw.Actions))
		seen := map[string]bool{}
		for _, action := range raw.Actions {
			action = strings.TrimSpace(action)
			if !IsValidAction(action) {
				return nil, fmt.Errorf("tiers[%d] action %q is not allowed", i, action)
			}
			if seen[action] {
				continue
			}
			seen[action] = true
			actions = append(actions, action)
		}
		duration := raw.Duration
		if strings.TrimSpace(duration) == "" {
			duration = cooldown
		}
		duration, err = normalizeDuration(duration, 30*time.Minute, "duration")
		if err != nil {
			return nil, fmt.Errorf("tiers[%d]: %w", i, err)
		}
		out.Tiers = append(out.Tiers, EscalationTier{At: at, Actions: actions, Duration: duration})
	}
	return out, nil
}

func normalizeDuration(raw string, def time.Duration, name string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return def.String(), nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%s must be a duration such as 30m or 24h", name)
	}
	if d < time.Minute || d > 30*24*time.Hour {
		return "", fmt.Errorf("%s must be between 1m and 720h", name)
	}
	return d.String(), nil
}

func validateCondition(c Condition, allowed []string, depth int, nodes *int, ruleKey string) error {
	if depth > MaxConditionDepth {
		return fmt.Errorf("nesting depth exceeds %d", MaxConditionDepth)
	}
	*nodes++
	if *nodes > MaxConditionNodes {
		return fmt.Errorf("condition tree exceeds %d nodes", MaxConditionNodes)
	}
	hasAll := len(c.All) > 0
	hasAny := len(c.Any) > 0
	hasLeaf := c.Field != "" || c.Op != "" || c.Value != nil
	if hasAll && hasAny {
		return errors.New("a condition cannot contain both all and any")
	}
	if hasAll || hasAny {
		if hasLeaf {
			return errors.New("a composite condition cannot also have field/op/value")
		}
		children := c.All
		if hasAny {
			children = c.Any
		}
		for _, child := range children {
			if err := validateCondition(child, allowed, depth+1, nodes, ruleKey); err != nil {
				return err
			}
		}
		return nil
	}
	if strings.TrimSpace(c.Field) == "" {
		return errors.New("leaf condition requires field")
	}
	if !slices.Contains(allowed, c.Field) {
		if !(strings.HasPrefix(ruleKey, "custom.") && strings.HasPrefix(c.Field, "custom.") && validFieldName(strings.TrimPrefix(c.Field, "custom."))) {
			return fmt.Errorf("field %q is not allowed for %s", c.Field, ruleKey)
		}
	}
	if !allowedOperators[c.Op] {
		return fmt.Errorf("operator %q is not allowed", c.Op)
	}
	if c.Value == nil {
		return errors.New("leaf condition requires value")
	}
	switch c.Op {
	case "gt", "gte", "lt", "lte":
		if _, ok := toFloat(c.Value); !ok {
			return fmt.Errorf("operator %q requires a numeric value", c.Op)
		}
	case "in", "not_in":
		vals, ok := toSlice(c.Value)
		if !ok || len(vals) == 0 {
			return fmt.Errorf("operator %q requires a non-empty array", c.Op)
		}
		if len(vals) > MaxListValues {
			return fmt.Errorf("operator %q allows at most %d values", c.Op, MaxListValues)
		}
		for _, v := range vals {
			if !isScalar(v) {
				return fmt.Errorf("operator %q values must be strings, numbers, or booleans", c.Op)
			}
			if s, ok := v.(string); ok && len([]rune(s)) > maxStringValueRunes {
				return fmt.Errorf("string value is too long")
			}
		}
	default:
		if !isScalar(c.Value) {
			return fmt.Errorf("operator %q requires a scalar value", c.Op)
		}
		if s, ok := c.Value.(string); ok && len([]rune(s)) > maxStringValueRunes {
			return fmt.Errorf("string value is too long")
		}
	}
	return nil
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, bool, float64, float32, int, int64, int32, uint, uint64, json.Number:
		return true
	default:
		return false
	}
}

func toSlice(v any) ([]any, bool) {
	switch vals := v.(type) {
	case []any:
		return vals, true
	case []string:
		out := make([]any, len(vals))
		for i := range vals {
			out[i] = vals[i]
		}
		return out, true
	case []float64:
		out := make([]any, len(vals))
		for i := range vals {
			out[i] = vals[i]
		}
		return out, true
	default:
		return nil, false
	}
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

// Checksum returns a stable content hash for one policy version.
func Checksum(mode string, rules []Rule) (string, error) {
	body, err := json.Marshal(struct {
		Mode  string `json:"mode"`
		Rules []Rule `json:"rules"`
	}{Mode: mode, Rules: rules})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// CompileEffectiveRules merges enabled policies by scope specificity and
// same-rule-key override. A more specific rule with enabled=false removes
// the inherited rule.
func CompileEffectiveRules(bindings []PolicyBinding) ([]EffectiveRule, error) {
	sorted := append([]PolicyBinding(nil), bindings...)
	for i := range sorted {
		sorted[i].Mode = strings.TrimSpace(sorted[i].Mode)
		if !IsValidMode(sorted[i].Mode) {
			return nil, fmt.Errorf("policy %q has invalid mode %q", sorted[i].PolicyID, sorted[i].Mode)
		}
		if !IsValidScope(sorted[i].ScopeType, sorted[i].ScopeID) {
			return nil, fmt.Errorf("policy %q has invalid scope", sorted[i].PolicyID)
		}
		rules, err := NormalizeAndValidateRules(sorted[i].Rules)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", sorted[i].PolicyID, err)
		}
		sorted[i].Rules = rules
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := ScopeRank(sorted[i].ScopeType), ScopeRank(sorted[j].ScopeType)
		if ri != rj {
			return ri < rj
		}
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		if !sorted[i].UpdatedAt.Equal(sorted[j].UpdatedAt) {
			return sorted[i].UpdatedAt.Before(sorted[j].UpdatedAt)
		}
		return sorted[i].PolicyID < sorted[j].PolicyID
	})

	merged := make(map[string]EffectiveRule)
	for _, b := range sorted {
		for _, r := range b.Rules {
			if !r.IsEnabled() {
				delete(merged, r.RuleKey)
				continue
			}
			merged[r.RuleKey] = EffectiveRule{
				Rule: r, Mode: b.Mode, PolicyID: b.PolicyID,
				PolicyVersionID: b.PolicyVersionID, PolicyName: b.PolicyName,
				ScopeType: b.ScopeType, ScopeID: b.ScopeID,
				ScopeRank: ScopeRank(b.ScopeType), Priority: b.Priority,
			}
		}
	}
	out := make([]EffectiveRule, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ScopeRank != out[j].ScopeRank {
			return out[i].ScopeRank < out[j].ScopeRank
		}
		if out[i].Rule.RuleKey != out[j].Rule.RuleKey {
			return out[i].Rule.RuleKey < out[j].Rule.RuleKey
		}
		return out[i].PolicyID < out[j].PolicyID
	})
	return out, nil
}
