package risk

import (
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestValidateRulesDefaultsAndRejectsUnknowns(t *testing.T) {
	rules, err := NormalizeAndValidateRules([]Rule{{
		RuleKey: "license.distinct_ips",
		Conditions: Condition{All: []Condition{
			{Field: "distinct_ips", Op: "gte", Value: float64(3)},
		}},
		ScoreDelta: 25,
		Actions:    []string{ActionCreateEvent, ActionNotify},
	}})
	if err != nil {
		t.Fatalf("NormalizeAndValidateRules: %v", err)
	}
	if rules[0].Window != "15m" || rules[0].Severity != SeverityMedium || rules[0].ScoreDelta != 25 {
		t.Fatalf("defaults not applied: %+v", rules[0])
	}
	if _, err := NormalizeAndValidateRules([]Rule{{
		RuleKey:    "license.unknown",
		Conditions: Condition{Field: "distinct_ips", Op: "gte", Value: 1},
	}}); err == nil {
		t.Fatal("unknown rule key accepted")
	}
	if _, err := NormalizeAndValidateRules([]Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: Condition{Field: "password", Op: "eq", Value: "x"},
	}}); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := NormalizeAndValidateRules([]Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: Condition{Field: "distinct_ips", Op: "regex", Value: ".*"},
	}}); err == nil {
		t.Fatal("unknown operator accepted")
	}
}

func TestValidateCustomRule(t *testing.T) {
	rules, err := NormalizeAndValidateRules([]Rule{{
		RuleKey: "custom.payment_risk",
		Subject: SubjectLicense,
		Conditions: Condition{All: []Condition{
			{Field: "signal_value", Op: "gte", Value: 0.8},
			{Field: "custom.provider", Op: "eq", Value: "internal"},
		}},
		Actions: []string{ActionNotify},
	}})
	if err != nil {
		t.Fatalf("custom rule: %v", err)
	}
	if rules[0].Subject != SubjectLicense || rules[0].Actions[0] != ActionNotify {
		t.Fatalf("custom rule normalized unexpectedly: %+v", rules[0])
	}
}

func TestCompileEffectiveRulesScopeOverrideAndDisable(t *testing.T) {
	now := time.Now()
	broad, _ := NormalizeAndValidateRules([]Rule{{
		RuleKey:    "license.distinct_ips",
		Conditions: Condition{Field: "distinct_ips", Op: "gte", Value: 3},
		Actions:    []string{ActionNotify},
	}})
	narrow, _ := NormalizeAndValidateRules([]Rule{{
		RuleKey: "license.distinct_ips",
		Enabled: boolPtr(false),
	}})
	other, _ := NormalizeAndValidateRules([]Rule{{
		RuleKey:    "license.ip_change_burst",
		Conditions: Condition{Field: "ip_changes", Op: "gte", Value: 4},
		Actions:    []string{ActionNotify},
	}})
	effective, err := CompileEffectiveRules([]PolicyBinding{
		{PolicyID: "p-system", PolicyVersionID: "v1", ScopeType: ScopeSystem, Mode: ModeObserve, Rules: broad, UpdatedAt: now},
		{PolicyID: "p-license", PolicyVersionID: "v2", ScopeType: ScopeLicense, ScopeID: "lic-1", Mode: ModeEnforce, Rules: narrow, UpdatedAt: now.Add(time.Minute)},
		{PolicyID: "p-product", PolicyVersionID: "v3", ScopeType: ScopeProduct, ScopeID: "prod-1", Mode: ModeAlert, Rules: other, UpdatedAt: now},
	})
	if err != nil {
		t.Fatalf("CompileEffectiveRules: %v", err)
	}
	if len(effective) != 1 || effective[0].Rule.RuleKey != "license.ip_change_burst" {
		t.Fatalf("effective rules = %+v, want only non-overridden sibling", effective)
	}
}

func TestEvaluateModesAndOperationFiltering(t *testing.T) {
	rules, err := NormalizeAndValidateRules([]Rule{{
		RuleKey: "license.distinct_ips",
		Conditions: Condition{All: []Condition{
			{Field: "distinct_ips", Op: "gte", Value: 3},
		}},
		ScoreDelta: 30,
		Actions:    []string{ActionBlockActivation, ActionNotify},
	}})
	if err != nil {
		t.Fatal(err)
	}
	metrics := MetricsByWindow{"15m": {"distinct_ips": int64(4)}}
	observe := EvaluateRules([]EffectiveRule{{
		Rule: rules[0], Mode: ModeObserve, PolicyID: "p",
	}}, metrics, OperationActivate, false, false, 0)
	if observe.Decision != DecisionObserve || len(observe.Actions) != 1 || observe.Actions[0] != ActionObserve {
		t.Fatalf("observe result = %+v", observe)
	}
	alert := EvaluateRules([]EffectiveRule{{
		Rule: rules[0], Mode: ModeAlert, PolicyID: "p",
	}}, metrics, OperationActivate, false, false, 0)
	if alert.Decision != DecisionNotify || len(alert.Actions) != 1 || alert.Actions[0] != ActionNotify {
		t.Fatalf("alert result = %+v", alert)
	}
	enforceActivate := EvaluateRules([]EffectiveRule{{
		Rule: rules[0], Mode: ModeEnforce, PolicyID: "p",
	}}, metrics, OperationActivate, false, false, 0)
	if enforceActivate.Decision != DecisionBlock {
		t.Fatalf("enforce activation = %+v, want block", enforceActivate)
	}
	enforceVerify := EvaluateRules([]EffectiveRule{{
		Rule: rules[0], Mode: ModeEnforce, PolicyID: "p",
	}}, metrics, OperationVerify, false, false, 0)
	if enforceVerify.Decision != DecisionNotify {
		t.Fatalf("activation-only block on verify = %+v, want notify", enforceVerify)
	}
}

func TestTrustedEgressExemptionAndScoreBands(t *testing.T) {
	rules, _ := NormalizeAndValidateRules([]Rule{{
		RuleKey:             "license.distinct_ips",
		Conditions:          Condition{Field: "distinct_ips", Op: "gte", Value: 3},
		Actions:             []string{ActionNotify},
		TrustedEgressExempt: true,
	}})
	metrics := MetricsByWindow{"15m": {"distinct_ips": 4}}
	got := EvaluateRules([]EffectiveRule{{Rule: rules[0], Mode: ModeAlert}}, metrics, OperationVerify, true, false, 0)
	if len(got.Matches) != 0 {
		t.Fatalf("trusted egress should exempt rule, got %+v", got.Matches)
	}
	if ScoreState(0) != StateNormal || ScoreState(30) != StateWatch || ScoreState(60) != StateReview || ScoreState(80) != StateRestricted {
		t.Fatal("score bands changed unexpectedly")
	}
}

func TestValidateEscalationRequiresOrderedThresholdsAndBoundedDurations(t *testing.T) {
	base := Rule{
		RuleKey:    "license.verify_fail_burst",
		Conditions: Condition{Field: "failed_verifications", Op: "gte", Value: 5},
		Actions:    []string{ActionNotify},
		Escalation: &Escalation{Enabled: true, Tiers: []EscalationTier{
			{At: 1, Actions: []string{ActionNotify}, Duration: "15m"},
			{At: 3, Actions: []string{ActionThrottle}, Duration: "1h"},
		}},
	}
	rules, err := NormalizeAndValidateRules([]Rule{base})
	if err != nil {
		t.Fatalf("valid escalation rejected: %v", err)
	}
	esc := rules[0].Escalation
	if esc == nil || !esc.Enabled || esc.ResetAfter != "24h0m0s" || len(esc.Tiers) != 2 {
		t.Fatalf("normalized escalation = %+v", esc)
	}
	if esc.Tiers[0].Duration != "15m0s" || esc.Tiers[1].Duration != "1h0m0s" {
		t.Fatalf("tier durations = %+v", esc.Tiers)
	}

	cases := []struct {
		name string
		esc  *Escalation
	}{
		{"first tier not one", &Escalation{Enabled: true, Tiers: []EscalationTier{{At: 2, Actions: []string{ActionNotify}}}}},
		{"not increasing", &Escalation{Enabled: true, Tiers: []EscalationTier{
			{At: 1, Actions: []string{ActionNotify}}, {At: 1, Actions: []string{ActionThrottle}},
		}}},
		{"invalid action", &Escalation{Enabled: true, Tiers: []EscalationTier{{At: 1, Actions: []string{"ban_forever"}}}}},
		{"short duration", &Escalation{Enabled: true, Tiers: []EscalationTier{{At: 1, Actions: []string{ActionNotify}, Duration: "30s"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := base
			rule.Escalation = tc.esc
			if _, err := NormalizeAndValidateRules([]Rule{rule}); err == nil {
				t.Fatal("invalid escalation was accepted")
			}
		})
	}
}

func TestEscalationRespectsModeAndSelectsHighestReachedTier(t *testing.T) {
	esc := &Escalation{Enabled: true, ResetAfter: "24h0m0s", Tiers: []EscalationTier{
		{At: 1, Actions: []string{ActionNotify}, Duration: "15m0s"},
		{At: 3, Actions: []string{ActionBlockVerify}, Duration: "1h0m0s"},
	}}
	_, tier, ok := ActiveEscalationTier(esc, 2)
	if !ok || tier != 1 {
		t.Fatalf("count 2 tier = %d ok=%v, want tier 1", tier, ok)
	}
	selected, tier, ok := ActiveEscalationTier(esc, 7)
	if !ok || tier != 2 || selected.Actions[0] != ActionBlockVerify {
		t.Fatalf("count 7 selected = %+v tier=%d ok=%v", selected, tier, ok)
	}
	if decision, actions := ResolveActions(ModeObserve, selected.Actions, OperationVerify); decision != DecisionObserve || len(actions) != 1 || actions[0] != ActionObserve {
		t.Fatalf("observe mode escalated into enforcement: %s %v", decision, actions)
	}
	if decision, actions := ResolveActions(ModeAlert, selected.Actions, OperationVerify); decision != DecisionNotify || len(actions) != 1 || actions[0] != ActionNotify {
		t.Fatalf("alert mode escalated into enforcement: %s %v", decision, actions)
	}
	if decision, actions := ResolveActions(ModeEnforce, selected.Actions, OperationVerify); decision != DecisionBlock || len(actions) != 1 || actions[0] != ActionBlockVerify {
		t.Fatalf("enforce mode verify = %s %v, want block", decision, actions)
	}
	if decision, actions := ResolveActions(ModeEnforce, selected.Actions, OperationActivate); decision != DecisionObserve || len(actions) != 0 {
		t.Fatalf("verify block leaked into activation: %s %v", decision, actions)
	}
}
