package model

import "time"

const (
	DeviceTransferActionDeny   = "deny"
	DeviceTransferActionReview = "review"

	DeviceTransferDecisionAllowed        = "allowed"
	DeviceTransferDecisionDenied         = "denied"
	DeviceTransferDecisionReviewRequired = "review_required"
)

// DeviceTransferPolicy controls the lifecycle of a device release. It is
// scoped system → product → plan → license. The most specific row replaces
// the broader row; no row means the permissive built-in default.
type DeviceTransferPolicy struct {
	ScopeType          string    `bun:",pk" json:"scope_type"`
	ScopeID            string    `bun:",pk,default:''" json:"scope_id"`
	AllowTransfer      bool      `bun:",notnull,default:true" json:"allow_transfer"`
	CooldownSeconds    int       `bun:",notnull,default:0" json:"cooldown_seconds"`
	QuotaLimit         int       `bun:",notnull,default:0" json:"quota_limit"`
	QuotaWindowMinutes int       `bun:",notnull,default:1440" json:"quota_window_minutes"`
	OverLimitAction    string    `bun:",notnull,default:'deny'" json:"over_limit_action"`
	UpdatedBy          string    `bun:",notnull,default:''" json:"updated_by,omitempty"`
	CreatedAt          time.Time `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt          time.Time `bun:",nullzero,default:now()" json:"updated_at"`
}

// DefaultDeviceTransferPolicy preserves existing behaviour until an
// administrator configures a narrower scope.
func DefaultDeviceTransferPolicy() DeviceTransferPolicy {
	return DeviceTransferPolicy{
		ScopeType: "system", AllowTransfer: true, CooldownSeconds: 0,
		QuotaLimit: 0, QuotaWindowMinutes: 1440,
		OverLimitAction: DeviceTransferActionDeny,
	}
}

// DeviceTransferEvent is the admin-only journal of one device-release
// attempt. It intentionally keeps only the non-reversible device reference.
type DeviceTransferEvent struct {
	ID              string    `bun:",pk" json:"id"`
	LicenseID       string    `bun:",notnull" json:"license_id"`
	ProductID       string    `bun:",notnull,default:''" json:"product_id"`
	DeviceRef       string    `bun:",notnull,default:''" json:"device_ref,omitempty"`
	IPAddress       string    `bun:",notnull,default:''" json:"ip_address,omitempty"`
	Decision        string    `bun:",notnull" json:"decision"`
	ReasonCode      string    `bun:",notnull,default:''" json:"reason_code,omitempty"`
	PolicyScopeType string    `bun:",notnull,default:''" json:"policy_scope_type,omitempty"`
	PolicyScopeID   string    `bun:",notnull,default:''" json:"policy_scope_id,omitempty"`
	CreatedAt       time.Time `bun:",nullzero,default:now()" json:"created_at"`
}
