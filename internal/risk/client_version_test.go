package risk

import (
	"context"
	"testing"
)

func TestNormalizeClientVersion(t *testing.T) {
	valid := map[string]string{
		"1.2.3":               "1.2.3",
		"v1.2.3":              "1.2.3",
		" V1.2":               "1.2.0",
		"2.0.0-beta.1+build5": "2.0.0-beta.1",
	}
	for raw, want := range valid {
		got, ok := NormalizeClientVersion(raw)
		if !ok || got != want {
			t.Errorf("NormalizeClientVersion(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "latest", ">=1.2.3", "1.2.3.4", "js/1.2.3"} {
		if got, ok := NormalizeClientVersion(raw); ok || got != "" {
			t.Errorf("NormalizeClientVersion(%q) = %q, %v; want invalid", raw, got, ok)
		}
	}
}

func TestClientVersionComparisonAndContext(t *testing.T) {
	if !ClientVersionBelow("1.9.9", "2.0.0") || ClientVersionBelow("2.0.0", "2.0.0") {
		t.Fatal("semantic version floor comparison failed")
	}
	if ClientVersionBelow("invalid", "2.0.0") || ClientVersionBelow("1.0.0", "invalid") {
		t.Fatal("invalid versions must not be treated as below the floor")
	}
	ctx := WithClientVersion(context.Background(), "v1.2.3")
	if got := ClientVersionFromContext(ctx); got != "1.2.3" {
		t.Fatalf("context version = %q", got)
	}
	ctx = WithClientVersion(ctx, "not-a-version")
	if got := ClientVersionFromContext(ctx); got != "1.2.3" {
		t.Fatalf("invalid update replaced context version: %q", got)
	}
}
