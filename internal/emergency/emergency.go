// Package emergency defines the closed vocabulary for the independent
// emergency-switch control plane. It deliberately has no dependency on
// the dynamic risk engine.
package emergency

import "strings"

const (
	OperationActivate          = "activate"
	OperationVerify            = "verify"
	OperationSeatClaim         = "seat_claim"
	OperationUsage             = "usage"
	OperationEntitlement       = "entitlement"
	OperationFloatingCheckout  = "floating_checkout"
	OperationFloatingHeartbeat = "floating_heartbeat"
	OperationDownload          = "download"
	OperationFeed              = "feed"
	OperationSignup            = "signup"
)

// AllOperations is the complete, stable set accepted by the admin API
// and the request guard.
func AllOperations() []string {
	return []string{
		OperationActivate, OperationVerify, OperationSeatClaim,
		OperationUsage, OperationEntitlement,
		OperationFloatingCheckout, OperationFloatingHeartbeat,
		OperationDownload, OperationFeed, OperationSignup,
	}
}

func IsValidOperation(operation string) bool {
	operation = strings.TrimSpace(operation)
	for _, candidate := range AllOperations() {
		if operation == candidate {
			return true
		}
	}
	return false
}
