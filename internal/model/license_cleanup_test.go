package model

import (
	"testing"
	"time"
)

func TestAssessLicenseCleanup(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	withinGrace := now.Add(-2 * 24 * time.Hour)
	pastGrace := now.Add(-8 * 24 * time.Hour)
	future := now.Add(time.Hour)
	plan := &Plan{GraceDays: 7}
	devicePlan := &Plan{GraceDays: 2}

	tests := []struct {
		name            string
		lic             *License
		hasSubscription bool
		want            LicenseCleanupAssessment
	}{
		{
			name: "revoked",
			lic:  &License{Status: StatusRevoked, Plan: plan},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "expired",
			lic:  &License{Status: StatusExpired, Plan: plan},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "canceled without expiry",
			lic:  &License{Status: StatusCanceled, Plan: plan},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "canceled at expiry",
			lic:  &License{Status: StatusCanceled, Plan: plan, ValidUntil: &now},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "canceled with future expiry",
			lic:  &License{Status: StatusCanceled, Plan: plan, ValidUntil: &future},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive},
		},
		{
			name: "active perpetual",
			lic:  &License{Status: StatusActive, Plan: &Plan{LicenseType: "perpetual", GraceDays: 7}},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive},
		},
		{
			name: "active with future expiry",
			lic:  &License{Status: StatusActive, Plan: plan, ValidUntil: &future},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive},
		},
		{
			name: "active past expiry within grace",
			lic:  &License{Status: StatusActive, Plan: plan, ValidUntil: &withinGrace},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive},
		},
		{
			name: "active past expiry after grace",
			lic:  &License{Status: StatusActive, Plan: plan, ValidUntil: &pastGrace},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "past due after grace",
			lic:  &License{Status: StatusPastDue, Plan: plan, ValidUntil: &pastGrace},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "finite activation term has no grace",
			lic: &License{
				Status:                StatusActive,
				Plan:                  plan,
				ActivationTermMinutes: 1440,
				ValidUntil:            &past,
			},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "suspended",
			lic:  &License{Status: StatusSuspended, Plan: plan, ValidUntil: &pastGrace},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonSuspended},
		},
		{
			name: "payment provider protects revoked license",
			lic: &License{
				Status:          StatusRevoked,
				Plan:            plan,
				PaymentProvider: "stripe",
			},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonPaymentRecord},
		},
		{
			name: "stripe subscription protects license",
			lic: &License{
				Status:               StatusRevoked,
				Plan:                 plan,
				StripeSubscriptionID: "sub_cleanup_test",
			},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonPaymentRecord},
		},
		{
			name: "paypal subscription protects license",
			lic: &License{
				Status:               StatusRevoked,
				Plan:                 plan,
				PayPalSubscriptionID: "I-CLEANUP-TEST",
			},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonPaymentRecord},
		},
		{
			name:            "subscription row protects license",
			lic:             &License{Status: StatusRevoked, Plan: plan},
			hasSubscription: true,
			want:            LicenseCleanupAssessment{Reason: LicenseCleanupReasonSubscriptionRecord},
		},
		{
			name: "device-scoped license still active",
			lic: &License{
				Status:              StatusActive,
				ActivationTermScope: ActivationTermScopeDevice,
				Plan:                devicePlan,
				ValidUntil:          &future,
			},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonStillActive},
		},
		{
			name: "revoked device-scoped license",
			lic: &License{
				Status:              StatusRevoked,
				ActivationTermScope: ActivationTermScopeDevice,
				Plan:                devicePlan,
			},
			want: LicenseCleanupAssessment{Deletable: true},
		},
		{
			name: "unknown status",
			lic:  &License{Status: "unknown", Plan: plan},
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonInvalidStatus},
		},
		{
			name: "missing license",
			lic:  nil,
			want: LicenseCleanupAssessment{Reason: LicenseCleanupReasonInvalidStatus},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AssessLicenseCleanup(tc.lic, tc.hasSubscription, now)
			if got != tc.want {
				t.Fatalf("assessment = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLicenseCleanupTypeFor(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	withinGrace := now.Add(-2 * 24 * time.Hour)
	pastGrace := now.Add(-8 * 24 * time.Hour)
	future := now.Add(time.Hour)
	plan := &Plan{GraceDays: 7}

	tests := []struct {
		name string
		lic  *License
		want LicenseCleanupType
	}{
		{name: "nil", lic: nil, want: ""},
		{name: "revoked", lic: &License{Status: StatusRevoked, Plan: plan}, want: LicenseCleanupTypeRevoked},
		{name: "expired", lic: &License{Status: StatusExpired, Plan: plan}, want: LicenseCleanupTypeExpired},
		{name: "canceled without expiry", lic: &License{Status: StatusCanceled, Plan: plan}, want: LicenseCleanupTypeCanceled},
		{name: "canceled at expiry", lic: &License{Status: StatusCanceled, Plan: plan, ValidUntil: &now}, want: LicenseCleanupTypeCanceled},
		{name: "canceled with future expiry", lic: &License{Status: StatusCanceled, Plan: plan, ValidUntil: &future}, want: ""},
		{name: "active perpetual", lic: &License{Status: StatusActive, Plan: plan}, want: ""},
		{name: "active within grace", lic: &License{Status: StatusActive, Plan: plan, ValidUntil: &withinGrace}, want: ""},
		{name: "active past grace", lic: &License{Status: StatusActive, Plan: plan, ValidUntil: &pastGrace}, want: LicenseCleanupTypeStaleExpired},
		{name: "trialing past grace", lic: &License{Status: StatusTrialing, Plan: plan, ValidUntil: &pastGrace}, want: LicenseCleanupTypeStaleExpired},
		{name: "past due past grace", lic: &License{Status: StatusPastDue, Plan: plan, ValidUntil: &pastGrace}, want: LicenseCleanupTypeStaleExpired},
		{
			name: "finite activation term has no grace",
			lic: &License{
				Status:                StatusActive,
				Plan:                  plan,
				ActivationTermMinutes: 1440,
				ValidUntil:            &past,
			},
			want: LicenseCleanupTypeStaleExpired,
		},
		{name: "suspended", lic: &License{Status: StatusSuspended, Plan: plan, ValidUntil: &pastGrace}, want: ""},
		{name: "unknown status", lic: &License{Status: "unknown", Plan: plan}, want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := LicenseCleanupTypeFor(tc.lic, now); got != tc.want {
				t.Fatalf("cleanup type = %q, want %q", got, tc.want)
			}
		})
	}
}
