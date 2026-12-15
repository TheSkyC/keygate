package service

import (
	"context"
	"log/slog"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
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
