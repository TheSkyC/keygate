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

// LicenseCleanupType is the filterable class of an ended license. It is not
// stored: it is derived at query time from the status, expiry and grace period
// so a stale row that has not been swept to "expired" can be previewed
// explicitly without making it part of the default cleanup scope.
type LicenseCleanupType string

const (
	LicenseCleanupTypeRevoked      LicenseCleanupType = "revoked"
	LicenseCleanupTypeExpired      LicenseCleanupType = "expired"
	LicenseCleanupTypeCanceled     LicenseCleanupType = "canceled"
	LicenseCleanupTypeStaleExpired LicenseCleanupType = "stale_expired"
)

// LicenseCleanupAssessment is the server-side answer to whether a license is
// permanently deletable. It is shared by single deletion and bulk cleanup so
// the UI cannot widen either operation's eligibility rules.
type LicenseCleanupAssessment struct {
	Deletable bool                 `json:"deletable"`
	Reason    LicenseCleanupReason `json:"reason,omitempty"`
}

// LicenseCleanupTypeFor classifies a license for the cleanup preview. It
// deliberately returns the empty string for still-usable rows and for
// suspended rows, which are never part of an "ended license" filter.
//
// StaleExpired is the same rule as AssessLicenseCleanup's active/trialing/
// past_due branch: the stored status has not been swept yet, but valid_until
// plus the plan's grace period is already in the past.
func LicenseCleanupTypeFor(lic *License, now time.Time) LicenseCleanupType {
	if lic == nil {
		return ""
	}
	switch lic.Status {
	case StatusRevoked:
		return LicenseCleanupTypeRevoked
	case StatusExpired:
		return LicenseCleanupTypeExpired
	case StatusCanceled:
		if lic.ValidUntil == nil || !lic.ValidUntil.After(now) {
			return LicenseCleanupTypeCanceled
		}
	case StatusActive, StatusTrialing, StatusPastDue:
		if lic.ValidUntil == nil {
			return ""
		}
		grace := time.Duration(lic.GraceDays()) * 24 * time.Hour
		if now.After(lic.ValidUntil.Add(grace)) {
			return LicenseCleanupTypeStaleExpired
		}
	}
	return ""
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
