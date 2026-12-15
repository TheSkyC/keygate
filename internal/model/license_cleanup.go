package model

import (
	"strings"
	"time"
)

// MaxLicenseCleanupBatch is the most licenses one bulk cleanup may delete.
const MaxLicenseCleanupBatch = 500

// Audit actions used by the permanent license deletion flow. The audit table
// stores the entity and action separately; together they read as
// "license.deleted" and "license_cleanup.cleanup_completed".
const (
	AuditEntityLicense                 = "license"
	AuditEntityLicenseCleanup          = "license_cleanup"
	AuditActionLicenseDeleted          = "deleted"
	AuditActionLicenseCleanupCompleted = "cleanup_completed"
)

// LicenseCleanupReason is a machine-readable reason a license cannot be
// permanently deleted. An empty reason means the license is deletable.
type LicenseCleanupReason string

const (
	LicenseCleanupReasonStillActive        LicenseCleanupReason = "still_active"
	LicenseCleanupReasonSuspended          LicenseCleanupReason = "suspended"
	LicenseCleanupReasonPaymentRecord      LicenseCleanupReason = "payment_record"
	LicenseCleanupReasonSubscriptionRecord LicenseCleanupReason = "subscription_record"
	LicenseCleanupReasonInvalidStatus      LicenseCleanupReason = "invalid_status"
)

// LicenseCleanupAssessment is the server-side answer to whether a license is
// permanently deletable. It is shared by single deletion and bulk cleanup so
// the UI cannot widen either operation's eligibility rules.
type LicenseCleanupAssessment struct {
	Deletable bool                 `json:"deletable"`
	Reason    LicenseCleanupReason `json:"reason,omitempty"`
}

// HasPaymentRecord reports whether a license is linked to a payment channel.
// Checking every persisted payment identifier is deliberately conservative:
// deleting a paid row cascades into billing history and must never be treated
// as ordinary cleanup.
func (l *License) HasPaymentRecord() bool {
	if l == nil {
		return false
	}
	for _, value := range []string{
		l.PaymentProvider,
		l.StripeCustomerID,
		l.StripeSubscriptionID,
		l.PayPalSubscriptionID,
		l.StripePaymentIntentID,
		l.StripeCheckoutSessionID,
	} {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// AssessLicenseCleanup applies the permanent-deletion rules from the cleanup
// plan. It mirrors the availability rules in service.assertUsable: active,
// trialing and past-due licenses remain protected through their grace period,
// while canceled licenses are usable only until their valid_until.
func AssessLicenseCleanup(lic *License, hasSubscription bool, now time.Time) LicenseCleanupAssessment {
	if lic == nil {
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonInvalidStatus}
	}
	if lic.HasPaymentRecord() {
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonPaymentRecord}
	}
	if hasSubscription {
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonSubscriptionRecord}
	}

	switch lic.Status {
	case StatusRevoked, StatusExpired:
		return LicenseCleanupAssessment{Deletable: true}
	case StatusSuspended:
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonSuspended}
	case StatusCanceled:
		if lic.ValidUntil == nil || !lic.ValidUntil.After(now) {
			return LicenseCleanupAssessment{Deletable: true}
		}
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive}
	case StatusActive, StatusTrialing, StatusPastDue:
		if lic.ValidUntil == nil {
			return LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive}
		}
		grace := time.Duration(lic.GraceDays()) * 24 * time.Hour
		if now.After(lic.ValidUntil.Add(grace)) {
			return LicenseCleanupAssessment{Deletable: true}
		}
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive}
	default:
		return LicenseCleanupAssessment{Reason: LicenseCleanupReasonInvalidStatus}
	}
}
