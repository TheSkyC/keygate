package risk

import "testing"

func TestPolicyTemplatesAreValidAndObserveByDefault(t *testing.T) {
	templates := PolicyTemplates()
	if len(templates) != len(policyTemplateDefinitions) {
		t.Fatalf("valid templates = %d, want all %d definitions", len(templates), len(policyTemplateDefinitions))
	}
	seen := make(map[string]bool, len(templates))
	for _, template := range templates {
		if template.ID == "" || seen[template.ID] {
			t.Fatalf("template ID %q is empty or duplicated", template.ID)
		}
		seen[template.ID] = true
		if template.Mode != ModeObserve {
			t.Fatalf("template %s mode = %q, want observe", template.ID, template.Mode)
		}
		if len(template.Rules) == 0 {
			t.Fatalf("template %s has no rules", template.ID)
		}
		if _, err := NormalizeAndValidateRules(template.Rules); err != nil {
			t.Fatalf("template %s normalized rules failed: %v", template.ID, err)
		}
		got, ok := PolicyTemplateByID(template.ID)
		if !ok || got.Name != template.Name || len(got.Rules) != len(template.Rules) {
			t.Fatalf("lookup for %s = %+v, %v", template.ID, got, ok)
		}
	}
	if _, ok := PolicyTemplateByID("missing"); ok {
		t.Fatal("unknown template ID should not resolve")
	}
}
