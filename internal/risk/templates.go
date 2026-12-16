package risk

// PolicyTemplate is an ordinary, versioned risk policy preset. Creating
// from one always starts in observe mode; the resulting policy has no
// special runtime identity and can be edited or simulated like any other.
type PolicyTemplate struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Name     string `json:"name"`
	Summary  string `json:"summary"`
	Mode     string `json:"mode"`
	Rules    []Rule `json:"rules"`
}

// policyTemplateDefinitions is deliberately static. Thresholds are
// starting points for observation, not enforced defaults, and every
// rule still passes the same catalog validator as admin-created rules.
var policyTemplateDefinitions = []PolicyTemplate{
	{
		ID: "verify_failure_burst", Category: "failure",
		Name:    "Verification failure burst",
		Summary: "Watch repeated verification failures for one license, then escalate gradually after switching to enforce.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "license.verify_fail_burst", Window: "5m",
			Conditions: Condition{Field: "failed_verifications", Op: "gte", Value: 5},
			Severity:   SeverityHigh, ScoreDelta: 25,
			Actions:  []string{ActionNotify, ActionThrottle},
			Cooldown: "30m", DedupeWindow: "1h",
			Escalation: &Escalation{
				Enabled: true, ResetAfter: "24h",
				Tiers: []EscalationTier{
					{At: 1, Actions: []string{ActionNotify}, Duration: "15m"},
					{At: 3, Actions: []string{ActionThrottle}, Duration: "30m"},
					{At: 8, Actions: []string{ActionRequireReview}, Duration: "1h"},
				},
			},
		}},
	},
	{
		ID: "activation_burst", Category: "activation",
		Name:    "Activation burst",
		Summary: "Watch unusually dense activation activity on one license before enabling a tiered response.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "license.activation_burst", Window: "15m",
			Conditions: Condition{Field: "activation_count", Op: "gte", Value: 4},
			Severity:   SeverityHigh, ScoreDelta: 20,
			Actions:  []string{ActionNotify, ActionThrottle},
			Cooldown: "30m", DedupeWindow: "1h",
			Escalation: &Escalation{
				Enabled: true, ResetAfter: "24h",
				Tiers: []EscalationTier{
					{At: 1, Actions: []string{ActionNotify}, Duration: "15m"},
					{At: 3, Actions: []string{ActionThrottle}, Duration: "30m"},
					{At: 6, Actions: []string{ActionRequireReview}, Duration: "2h"},
				},
			},
		}},
	},
	{
		ID: "new_license_multipoint", Category: "license",
		Name:    "New license multipoint use",
		Summary: "Watch a newly issued license that quickly appears from multiple IP addresses.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "license.new_and_multipoint", Window: "15m",
			Conditions: Condition{All: []Condition{
				{Field: "license_age_minutes", Op: "lte", Value: 120},
				{Field: "distinct_ips", Op: "gte", Value: 2},
			}},
			Severity: SeverityHigh, ScoreDelta: 30,
			Actions:  []string{ActionNotify, ActionRequireReview},
			Cooldown: "1h", DedupeWindow: "1h",
		}},
	},
	{
		ID: "device_transfer_burst", Category: "seat",
		Name:    "Device transfer burst",
		Summary: "Watch repeated device releases on one license while the transfer policy remains the enforcement layer.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "seat.transfer_burst", Window: "1h",
			Conditions: Condition{Field: "transfers", Op: "gte", Value: 3},
			Severity:   SeverityMedium, ScoreDelta: 20,
			Actions:  []string{ActionNotify, ActionRequireReview},
			Cooldown: "1h", DedupeWindow: "1h",
		}},
	},
	{
		ID: "ip_verification_failure_burst", Category: "failure",
		Name:    "IP verification failure burst",
		Summary: "Watch concentrated verification failures from one IP address across licenses.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "ip.verify_fail_burst", Window: "5m",
			Conditions: Condition{Field: "failed_verifications", Op: "gte", Value: 10},
			Severity:   SeverityHigh, ScoreDelta: 25,
			Actions:  []string{ActionNotify, ActionThrottle},
			Cooldown: "30m", DedupeWindow: "1h", TrustedEgressExempt: true,
			Escalation: &Escalation{
				Enabled: true, ResetAfter: "12h",
				Tiers: []EscalationTier{
					{At: 1, Actions: []string{ActionNotify}, Duration: "15m"},
					{At: 3, Actions: []string{ActionThrottle}, Duration: "30m"},
				},
			},
		}},
	},
	{
		ID: "shared_nat_compatibility", Category: "network",
		Name:    "Shared NAT compatibility",
		Summary: "Watch multi-license IP concentration while excluding labelled shared and trusted egress.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "ip.multi_license", Window: "1h",
			Conditions: Condition{All: []Condition{
				{Field: "distinct_licenses", Op: "gte", Value: 5},
				{Field: "is_shared_network", Op: "eq", Value: false},
			}},
			Severity: SeverityMedium, ScoreDelta: 15,
			Actions: []string{ActionNotify}, Cooldown: "1h", DedupeWindow: "1h",
			TrustedEgressExempt: true,
		}},
	},
	{
		ID: "license_geo_change", Category: "network",
		Name:    "License geography change",
		Summary: "Watch one license appearing in multiple countries; requires local GeoIP enrichment for useful results.",
		Mode:    ModeObserve,
		Rules: []Rule{{
			RuleKey: "license.geo_change", Window: "1h",
			Conditions: Condition{Field: "distinct_countries", Op: "gte", Value: 2},
			Severity:   SeverityMedium, ScoreDelta: 20,
			Actions:  []string{ActionNotify, ActionRequireReview},
			Cooldown: "1h", DedupeWindow: "1h", TrustedEgressExempt: true,
		}},
	},
	{
		ID: "client_version_drift", Category: "client",
		Name:    "Client version drift",
		Summary: "Watch clients below the product minimum or behind the latest stable release without replacing release gates.",
		Mode:    ModeObserve,
		Rules: []Rule{
			{
				RuleKey: "client.unsupported_version", Window: "24h",
				Conditions: Condition{All: []Condition{
					{Field: "client_version_known", Op: "eq", Value: true},
					{Field: "client_below_supported", Op: "eq", Value: true},
					{Field: "request_count", Op: "gte", Value: 2},
				}},
				Severity: SeverityMedium, ScoreDelta: 15,
				Actions:  []string{ActionNotify, ActionRequireReview},
				Cooldown: "1h", DedupeWindow: "24h",
			},
			{
				RuleKey: "client.outdated_version", Window: "24h",
				Conditions: Condition{All: []Condition{
					{Field: "client_version_known", Op: "eq", Value: true},
					{Field: "client_outdated", Op: "eq", Value: true},
					{Field: "request_count", Op: "gte", Value: 5},
				}},
				Severity: SeverityLow, ScoreDelta: 5,
				Actions:  []string{ActionNotify},
				Cooldown: "1h", DedupeWindow: "24h",
			},
		},
	},
}

// PolicyTemplates returns normalized copies in stable order.
func PolicyTemplates() []PolicyTemplate {
	out := make([]PolicyTemplate, 0, len(policyTemplateDefinitions))
	for _, template := range policyTemplateDefinitions {
		normalized, err := NormalizeAndValidateRules(template.Rules)
		if err != nil {
			continue
		}
		template.Mode = ModeObserve
		template.Rules = normalized
		out = append(out, template)
	}
	return out
}

// PolicyTemplateByID returns one normalized template, if present.
func PolicyTemplateByID(id string) (PolicyTemplate, bool) {
	for _, template := range policyTemplateDefinitions {
		if template.ID != id {
			continue
		}
		normalized, err := NormalizeAndValidateRules(template.Rules)
		if err != nil {
			return PolicyTemplate{}, false
		}
		template.Mode = ModeObserve
		template.Rules = normalized
		return template, true
	}
	return PolicyTemplate{}, false
}
