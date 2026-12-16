// Package risk implements the typed policy DSL, rule catalog, condition
// evaluator and disposition mapping used by the IP / device risk center.
//
// It deliberately knows nothing about HTTP, SQL or license lifecycle state:
// inputs are normalized facts and outputs are explainable rule matches.
package risk

import "time"

const (
	ModeObserve = "observe"
	ModeAlert   = "alert"
	ModeEnforce = "enforce"
)

const (
	ScopeSystem  = "system"
	ScopeProduct = "product"
	ScopePlan    = "plan"
	ScopeLicense = "license"
)

const (
	SubjectLicense    = "license"
	SubjectIP         = "ip"
	SubjectDevice     = "device"
	SubjectActivation = "activation"
)

const (
	OperationActivate          = "activate"
	OperationSeatClaim         = "seat_claim"
	OperationVerify            = "verify"
	OperationUsage             = "usage"
	OperationEntitlement       = "entitlement"
	OperationFloatingCheckout  = "floating_checkout"
	OperationFloatingHeartbeat = "floating_heartbeat"
	OperationDownload          = "download"
	OperationFeed              = "feed"
	OperationDeactivate        = "deactivate"
	OperationFloatingCheckin   = "floating_checkin"
	OperationAuthFailure       = "auth_failure"
)

const (
	ActionObserve         = "observe"
	ActionNotify          = "notify"
	ActionThrottle        = "throttle"
	ActionRequireReview   = "require_review"
	ActionBlockActivation = "block_activation"
	ActionBlockSeatClaim  = "block_seat_claim"
	ActionBlockVerify     = "block_verify"
	ActionBlockDownload   = "block_download"
	ActionCreateEvent     = "create_event"
)

const (
	DecisionObserve       = "observe"
	DecisionNotify        = "notify"
	DecisionThrottle      = "throttle"
	DecisionRequireReview = "require_review"
	DecisionBlock         = "block"
	DecisionRestrict      = "restrict"
)

const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

const (
	StateNormal     = "normal"
	StateWatch      = "watch"
	StateReview     = "review"
	StateRestricted = "restricted"
)

// Rule is one normalized, typed rule. Enabled is optional so an omitted
// value means enabled; an explicit false is required to override an
// inherited rule from a broader scope.
type Rule struct {
	RuleKey             string      `json:"rule_key"`
	Enabled             *bool       `json:"enabled,omitempty"`
	Subject             string      `json:"subject,omitempty"`
	Window              string      `json:"window,omitempty"`
	Conditions          Condition   `json:"conditions"`
	Severity            string      `json:"severity,omitempty"`
	ScoreDelta          int         `json:"score_delta,omitempty"`
	Actions             []string    `json:"actions,omitempty"`
	DedupeWindow        string      `json:"dedupe_window,omitempty"`
	Cooldown            string      `json:"cooldown,omitempty"`
	TrustedEgressExempt bool        `json:"trusted_egress_exempt,omitempty"`
	Escalation          *Escalation `json:"escalation,omitempty"`
}

// Escalation is an optional per-rule progressive response ladder.
// Tiers are cumulative within ResetAfter and always capped by the
// policy mode: observe policies still observe, alert policies still
// alert, and only enforce policies may apply tier actions.
type Escalation struct {
	Enabled    bool             `json:"enabled"`
	ResetAfter string           `json:"reset_after,omitempty"`
	Tiers      []EscalationTier `json:"tiers,omitempty"`
}

// EscalationTier selects one response after At cumulative hits. Duration
// bounds any automatic restriction created for the tier; empty means the
// rule's normalized cooldown.
type EscalationTier struct {
	At       int      `json:"at"`
	Actions  []string `json:"actions"`
	Duration string   `json:"duration,omitempty"`
}

// IsEnabled treats an omitted enabled flag as true.
func (r Rule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// Condition is a bounded AND/OR tree. A leaf has Field, Op and Value;
// a composite has exactly one of All or Any.
type Condition struct {
	All   []Condition `json:"all,omitempty"`
	Any   []Condition `json:"any,omitempty"`
	Field string      `json:"field,omitempty"`
	Op    string      `json:"op,omitempty"`
	Value any         `json:"value,omitempty"`
}

// PolicyBinding is one enabled policy and its active compiled version.
type PolicyBinding struct {
	PolicyID        string    `json:"policy_id"`
	PolicyVersionID string    `json:"policy_version_id"`
	PolicyName      string    `json:"policy_name"`
	ScopeType       string    `json:"scope_type"`
	ScopeID         string    `json:"scope_id"`
	Priority        int       `json:"priority"`
	Mode            string    `json:"mode"`
	Rules           []Rule    `json:"rules"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// EffectiveRule is a rule after scope inheritance and same-key override.
type EffectiveRule struct {
	Rule            Rule   `json:"rule"`
	Mode            string `json:"mode"`
	PolicyID        string `json:"policy_id"`
	PolicyVersionID string `json:"policy_version_id"`
	PolicyName      string `json:"policy_name"`
	ScopeType       string `json:"scope_type"`
	ScopeID         string `json:"scope_id"`
	ScopeRank       int    `json:"scope_rank"`
	Priority        int    `json:"priority"`
}

// RuleDefinition is the allowlisted vocabulary for one rule key. Fields
// not listed here are rejected at policy save time.
type RuleDefinition struct {
	Key         string   `json:"key"`
	Category    string   `json:"category"`
	Subject     string   `json:"subject"`
	Description string   `json:"description"`
	Fields      []string `json:"fields"`
	Severity    string   `json:"severity"`
}

// RuleMatch is one explainable rule hit.
type RuleMatch struct {
	Rule       EffectiveRule `json:"rule"`
	Decision   string        `json:"decision"`
	Actions    []string      `json:"actions"`
	ScoreDelta int           `json:"score_delta"`
	Reason     string        `json:"reason"`
}

// EvaluationResult is the strongest disposition across all matched rules.
type EvaluationResult struct {
	Matches    []RuleMatch `json:"matches"`
	Decision   string      `json:"decision"`
	Actions    []string    `json:"actions"`
	ScoreDelta int         `json:"score_delta"`
	Reason     string      `json:"reason"`
}

// EvaluationInput supplies one window's normalized metrics and network
// context. All field values are exact typed values from the catalog.
type EvaluationInput struct {
	Metrics        map[string]any `json:"metrics"`
	TrustedEgress  bool           `json:"is_trusted_egress"`
	SharedNetwork  bool           `json:"is_shared_network"`
	Operation      string         `json:"operation"`
	LicenseAgeMins int            `json:"license_age_minutes,omitempty"`
}

// SeverityRank orders severities for escalation.
func SeverityRank(s string) int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	default:
		return 0
	}
}

// DecisionRank orders decisions for conflict resolution.
func DecisionRank(d string) int {
	switch d {
	case DecisionObserve:
		return 1
	case DecisionNotify:
		return 2
	case DecisionThrottle:
		return 3
	case DecisionRequireReview:
		return 4
	case DecisionBlock, DecisionRestrict:
		return 5
	default:
		return 0
	}
}

// ScoreState maps a 0..100 risk score to the documented state bands.
func ScoreState(score int) string {
	switch {
	case score >= 80:
		return StateRestricted
	case score >= 60:
		return StateReview
	case score >= 30:
		return StateWatch
	default:
		return StateNormal
	}
}
