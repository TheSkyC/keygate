package risk

import "testing"

func TestActionOperationMatrix(t *testing.T) {
	cases := []struct {
		name      string
		action    string
		operation string
		want      bool
	}{
		{"throttle usage", ActionThrottle, OperationUsage, true},
		{"throttle deactivate exemption", ActionThrottle, OperationDeactivate, false},
		{"throttle floating check-in exemption", ActionThrottle, OperationFloatingCheckin, false},
		{"review activation", ActionRequireReview, OperationActivate, true},
		{"review seat claim", ActionRequireReview, OperationSeatClaim, true},
		{"review verify", ActionRequireReview, OperationVerify, false},
		{"block activation", ActionBlockActivation, OperationActivate, true},
		{"block activation does not verify", ActionBlockActivation, OperationVerify, false},
		{"block seat claim", ActionBlockSeatClaim, OperationSeatClaim, true},
		{"block seat claim does not activate", ActionBlockSeatClaim, OperationActivate, false},
		{"block verify", ActionBlockVerify, OperationVerify, true},
		{"block verify does not activate", ActionBlockVerify, OperationActivate, false},
		{"block download", ActionBlockDownload, OperationDownload, true},
		{"block download feed", ActionBlockDownload, OperationFeed, true},
		{"block download does not verify", ActionBlockDownload, OperationVerify, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionApplies(tc.action, tc.operation); got != tc.want {
				t.Fatalf("ActionApplies(%q, %q) = %v, want %v", tc.action, tc.operation, got, tc.want)
			}
		})
	}
}
