package service

import (
	"context"
	"errors"
	"log/slog"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

// normalizeRequestIP canonicalizes an address before it reaches any
// policy check, database write or audit row. Invalid addresses stay
// empty; a policy-enabled path treats that as unavailable (fail closed).
func normalizeRequestIP(raw string) string {
	ip, _ := ippolicy.Normalize(raw)
	return ip
}

// ipDeviceRef returns the non-reversible device reference used in IP
// event rows. Non-device identifiers do not get a fabricated reference.
func ipDeviceRef(identifierType, identifier string) string {
	if identifierType == "device" && identifier != "" {
		return model.DeviceSeatReference(identifier)
	}
	return ""
}

// recordLicenseIP stores the aggregate and (optionally) a detail event.
// Audit recording must not turn a working license into an outage, so a
// store failure is logged rather than returned to the SDK caller.
func recordLicenseIP(ctx context.Context, st *store.Store, logger *slog.Logger, in store.LicenseIPUsageInput) {
	if st == nil {
		return
	}
	if err := st.RecordLicenseIPUsage(ctx, in); err != nil {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("license IP audit write failed",
			"license_id", in.LicenseID,
			"action", in.Action,
			"outcome", in.Outcome,
			"error", err)
	}
}

// auditAppErrorCode returns the stable public error code for an audit
// reason. Internal errors deliberately collapse to INTERNAL_ERROR so no
// database detail leaks into an append-only event row.
func auditAppErrorCode(err error) string {
	var ae *apperr.AppError
	if errors.As(err, &ae) && ae.Code != "" {
		return ae.Code
	}
	if err != nil {
		return "INTERNAL_ERROR"
	}
	return ""
}

// recordLicenseIPDecision records one completed public SDK decision. The
// caller decides whether the outcome is allowed, blocked or failed.
func recordLicenseIPDecision(ctx context.Context, st *store.Store, logger *slog.Logger, in store.LicenseIPUsageInput, outcome, reason string) {
	in.Outcome = outcome
	in.ReasonCode = reason
	recordLicenseIP(ctx, st, logger, in)
}

// enforceLicenseIPPolicy applies a license's allowlist to one public SDK
// use. A disabled allowlist never blocks. An enabled allowlist fails
// closed when the client address is unavailable or has no matching
// prefix, and records the denial without disclosing the configured CIDRs
// in the returned error.
func enforceLicenseIPPolicy(ctx context.Context, st *store.Store, logger *slog.Logger, lic *model.License, in store.LicenseIPUsageInput) error {
	if lic == nil || !lic.IPWhitelistEnabled {
		return nil
	}
	ip, ok := ippolicy.Normalize(in.IPAddress)
	if !ok {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("license IP policy could not determine client address",
			"license_id", lic.ID, "action", in.Action)
		return apperr.New(403, "IP_UNAVAILABLE", "client IP address is unavailable")
	}
	in.LicenseID = lic.ID
	in.IPAddress = ip
	allowed, err := st.LicenseIPAllowed(ctx, lic.ID, ip)
	if err != nil {
		return apperr.Internal(err)
	}
	if allowed {
		return nil
	}
	in.RecordEvent = true
	recordLicenseIPDecision(ctx, st, logger, in, model.IPOutcomeBlocked, "IP_NOT_ALLOWED")
	return apperr.New(403, "IP_NOT_ALLOWED", "current IP address is not allowed for this license")
}

// enforcePublicAccess applies the existing hard license policy first
// (allowlist) and then the additive dynamic risk center. The hard
// policy keeps its fail-closed semantics; the risk service fails open.
func enforcePublicAccess(ctx context.Context, st *store.Store, logger *slog.Logger, riskSvc *RiskService, lic *model.License, in store.LicenseIPUsageInput, operation string) error {
	if err := enforceLicenseIPPolicy(ctx, st, logger, lic, in); err != nil {
		return err
	}
	if riskSvc == nil || lic == nil {
		return nil
	}
	return riskSvc.Enforce(ctx, RiskCheckRequest{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		LicenseCreated: lic.CreatedAt, LicenseStatus: lic.Status,
		LicenseValidUntil: lic.ValidUntil, Operation: operation,
		IPAddress: in.IPAddress, DeviceRef: in.DeviceRef,
		DeviceSeatMode: lic.UsesDeviceSeats(),
	})
}
