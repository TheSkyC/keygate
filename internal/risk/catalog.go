package risk

import (
	"strings"
	"time"
)

var catalog = map[string]RuleDefinition{
	"license.distinct_ips": {
		Key: "license.distinct_ips", Category: "ip", Subject: SubjectLicense,
		Description: "Same license seen from multiple IP addresses in the window",
		Fields:      []string{"distinct_ips", "distinct_subnets"},
		Severity:    SeverityMedium,
	},
	"license.ip_change_burst": {
		Key: "license.ip_change_burst", Category: "ip", Subject: SubjectLicense,
		Description: "Frequent IP/subnet changes for one license",
		Fields:      []string{"distinct_ips", "distinct_subnets", "ip_changes"},
		Severity:    SeverityMedium,
	},
	"ip.multi_license": {
		Key: "ip.multi_license", Category: "ip", Subject: SubjectIP,
		Description: "One IP used by many licenses in the window",
		Fields:      []string{"distinct_licenses", "request_count"},
		Severity:    SeverityMedium,
	},
	"ip.seat_claim_burst": {
		Key: "ip.seat_claim_burst", Category: "seat", Subject: SubjectIP,
		Description: "Many device seats claimed from one IP",
		Fields:      []string{"distinct_licenses", "distinct_devices", "seat_claims"},
		Severity:    SeverityHigh,
	},
	"license.new_device_burst": {
		Key: "license.new_device_burst", Category: "device", Subject: SubjectLicense,
		Description: "Many new devices appear on one license",
		Fields:      []string{"distinct_devices", "new_devices", "distinct_ips"},
		Severity:    SeverityMedium,
	},
	"seat.churn": {
		Key: "seat.churn", Category: "seat", Subject: SubjectLicense,
		Description: "Repeated seat claim/revoke activity",
		Fields:      []string{"distinct_devices", "new_devices", "seat_claims", "seat_revocations", "seat_changes"},
		Severity:    SeverityMedium,
	},
	"device.multi_license": {
		Key: "device.multi_license", Category: "device", Subject: SubjectDevice,
		Description: "One non-reversible device reference used across multiple licenses",
		Fields:      []string{"distinct_licenses", "request_count"},
		Severity:    SeverityMedium,
	},
	"device.ip_volatility": {
		Key: "device.ip_volatility", Category: "network", Subject: SubjectDevice,
		Description: "One device reference changes IP frequently",
		Fields:      []string{"distinct_ips", "ip_changes", "request_count"},
		Severity:    SeverityHigh,
	},
	"ip.verify_fail_burst": {
		Key: "ip.verify_fail_burst", Category: "failure", Subject: SubjectIP,
		Description: "Many failed verifications from one IP",
		Fields:      []string{"failed_verifications", "request_count", "distinct_licenses"},
		Severity:    SeverityHigh,
	},
	"license.verify_fail_burst": {
		Key: "license.verify_fail_burst", Category: "failure", Subject: SubjectLicense,
		Description: "Many failed verifications for one license",
		Fields:      []string{"failed_verifications", "request_count"},
		Severity:    SeverityHigh,
	},
	"license.activation_burst": {
		Key: "license.activation_burst", Category: "activation", Subject: SubjectLicense,
		Description: "Rapid activation activity on one license",
		Fields:      []string{"activation_count", "distinct_ips", "distinct_devices", "license_age_minutes"},
		Severity:    SeverityMedium,
	},
	"network.hosting_or_proxy": {
		Key: "network.hosting_or_proxy", Category: "network", Subject: SubjectIP,
		Description: "IP classified as hosting, proxy, VPN or Tor",
		Fields:      []string{"is_hosting", "is_proxy", "is_vpn", "is_tor"},
		Severity:    SeverityLow,
	},
	"network.geo_context": {
		Key: "network.geo_context", Category: "network", Subject: SubjectIP,
		Description: "IP location or network operator matches a policy condition",
		Fields: []string{
			"country_code", "asn", "organization", "region",
			"is_hosting", "is_proxy", "is_vpn", "is_tor",
		},
		Severity: SeverityLow,
	},
	"license.geo_change": {
		Key: "license.geo_change", Category: "network", Subject: SubjectLicense,
		Description: "One license appears from multiple countries or regions",
		Fields:      []string{"distinct_countries", "distinct_regions", "distinct_ips", "license_age_minutes"},
		Severity:    SeverityMedium,
	},
	"client.outdated_version": {
		Key: "client.outdated_version", Category: "client", Subject: SubjectLicense,
		Description: "Client reports a version older than the latest published release",
		Fields: []string{
			"client_version", "client_version_known", "client_outdated",
			"latest_release_version", "request_count",
		},
		Severity: SeverityLow,
	},
	"client.unsupported_version": {
		Key: "client.unsupported_version", Category: "client", Subject: SubjectLicense,
		Description: "Client reports a version below the product's minimum supported version",
		Fields: []string{
			"client_version", "client_version_known", "client_below_supported",
			"minimum_supported_version", "request_count",
		},
		Severity: SeverityMedium,
	},
	"license.new_and_multipoint": {
		Key: "license.new_and_multipoint", Category: "license", Subject: SubjectLicense,
		Description: "New license used from multiple IPs/devices at once",
		Fields:      []string{"license_age_minutes", "distinct_ips", "distinct_devices"},
		Severity:    SeverityHigh,
	},
	"seat.transfer_burst": {
		Key: "seat.transfer_burst", Category: "seat", Subject: SubjectLicense,
		Description: "Repeated device releases for one license",
		Fields:      []string{"transfers", "transfer_attempts", "transfer_denied_count", "distinct_devices", "distinct_ips", "seat_revocations"},
		Severity:    SeverityMedium,
	},
	"ip.seat_transfer_burst": {
		Key: "ip.seat_transfer_burst", Category: "seat", Subject: SubjectIP,
		Description: "Device releases across multiple licenses from one IP",
		Fields:      []string{"transfers", "transfer_attempts", "transfer_denied_count", "distinct_licenses", "distinct_devices"},
		Severity:    SeverityHigh,
	},
	"license.device_churn": {
		Key: "license.device_churn", Category: "device", Subject: SubjectLicense,
		Description: "High device and seat turnover on one license",
		Fields:      []string{"transfers", "seat_revocations", "seat_claims", "distinct_devices"},
		Severity:    SeverityMedium,
	},
	"device.multi_license_transfer": {
		Key: "device.multi_license_transfer", Category: "device", Subject: SubjectDevice,
		Description: "One device reference released across multiple licenses",
		Fields:      []string{"transfers", "transfer_attempts", "distinct_licenses"},
		Severity:    SeverityMedium,
	},
}

var catalogOrder = []string{
	"license.distinct_ips", "license.ip_change_burst", "ip.multi_license",
	"ip.seat_claim_burst", "license.new_device_burst", "seat.churn",
	"device.multi_license", "device.ip_volatility", "ip.verify_fail_burst",
	"license.verify_fail_burst", "license.activation_burst",
	"network.hosting_or_proxy", "network.geo_context", "license.geo_change",
	"client.outdated_version", "client.unsupported_version", "license.new_and_multipoint",
	"seat.transfer_burst", "ip.seat_transfer_burst", "license.device_churn",
	"device.multi_license_transfer",
}

var allowedWindows = map[string]bool{
	"5m": true, "15m": true, "1h": true, "24h": true, "7d": true,
}

var allowedOperators = map[string]bool{
	"eq": true, "neq": true, "gt": true, "gte": true, "lt": true,
	"lte": true, "in": true, "not_in": true,
}

// Catalog returns the built-in rules in stable order.
func Catalog() []RuleDefinition {
	out := make([]RuleDefinition, 0, len(catalogOrder))
	for _, key := range catalogOrder {
		out = append(out, catalog[key])
	}
	return out
}

// LookupRule returns a built-in definition or a custom.* definition.
func LookupRule(key string) (RuleDefinition, bool) {
	if def, ok := catalog[key]; ok {
		return def, true
	}
	if isCustomRuleKey(key) {
		return RuleDefinition{
			Key: key, Category: "custom", Subject: SubjectLicense,
			Description: "Customer-supplied custom risk signal rule",
			Fields:      []string{"signal_value", "signal_severity"},
			Severity:    SeverityMedium,
		}, true
	}
	return RuleDefinition{}, false
}

func isCustomRuleKey(key string) bool {
	if !strings.HasPrefix(key, "custom.") || len(key) > 64 {
		return false
	}
	name := strings.TrimPrefix(key, "custom.")
	return validFieldName(name)
}

func validFieldName(name string) bool {
	if name == "" || len(name) > 40 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

// AllowedFields returns the rule's fields plus shared network context.
func AllowedFields(def RuleDefinition) []string {
	out := append([]string{}, def.Fields...)
	out = append(out, "is_trusted_egress", "is_shared_network")
	return out
}

// ActionApplies reports whether a rule action can govern an operation.
// Deactivate and floating check-in are always exempt.
func ActionApplies(action, operation string) bool {
	switch operation {
	case OperationDeactivate, OperationFloatingCheckin:
		return false
	}
	switch action {
	case ActionObserve, ActionNotify:
		return true
	case ActionThrottle:
		return true
	case ActionRequireReview:
		return operation == OperationActivate || operation == OperationSeatClaim
	case ActionBlockActivation:
		return operation == OperationActivate
	case ActionBlockSeatClaim:
		return operation == OperationSeatClaim
	case ActionBlockVerify:
		return operation == OperationVerify
	case ActionBlockDownload:
		return operation == OperationDownload || operation == OperationFeed
	default:
		return false
	}
}

// IsValidAction reports whether an action is accepted in a policy.
func IsValidAction(action string) bool {
	switch action {
	case ActionCreateEvent, ActionObserve, ActionNotify, ActionThrottle,
		ActionRequireReview, ActionBlockActivation, ActionBlockSeatClaim,
		ActionBlockVerify, ActionBlockDownload:
		return true
	default:
		return false
	}
}

// WindowDuration resolves a rule window name to its duration.
func WindowDuration(name string) (time.Duration, bool) {
	switch name {
	case "5m":
		return 5 * time.Minute, true
	case "15m":
		return 15 * time.Minute, true
	case "1h":
		return time.Hour, true
	case "24h":
		return 24 * time.Hour, true
	case "7d":
		return 7 * 24 * time.Hour, true
	default:
		return 0, false
	}
}
