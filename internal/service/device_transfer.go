package service

import (
	"math"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func (s *LicenseService) observeDeviceTransfer(lic *model.License, ip string, result *store.DeviceTransferResult, allowed bool) {
	if s.risk == nil {
		return
	}
	outcome := model.IPOutcomeBlocked
	if allowed {
		outcome = model.IPOutcomeAllowed
	}
	s.risk.RecordDeviceTransferObservation(RiskCheckRequest{
		LicenseID: lic.ID, ProductID: lic.ProductID, PlanID: lic.PlanID,
		Operation: risk.OperationDeactivate, IPAddress: normalizeRequestIP(ip),
		DeviceRef: result.DeviceRef,
	}, outcome)
}

func deviceTransferError(event *model.DeviceTransferEvent, retryAfter int) error {
	retryAfter = max(1, retryAfter)
	withRetry := func(err *apperr.AppError, retry int) error {
		return apperr.WithDetails(err, map[string]any{"retry_after": clampRetryAfter(retry)})
	}
	switch event.ReasonCode {
	case "transfer_disabled":
		return apperr.New(403, "DEVICE_TRANSFER_DISABLED", "device transfers are disabled for this license")
	case "cooldown":
		return withRetry(apperr.New(429, "DEVICE_TRANSFER_COOLDOWN", "device transfer cooldown is active"), retryAfter)
	case "quota_exceeded":
		return withRetry(apperr.New(429, "DEVICE_TRANSFER_LIMIT", "device transfer limit reached"), retryAfter)
	case "review_required":
		return apperr.New(403, "DEVICE_TRANSFER_REVIEW_REQUIRED", "device transfer requires administrator review")
	default:
		return apperr.New(403, "DEVICE_TRANSFER_BLOCKED", "device transfer is temporarily blocked")
	}
}

// clampRetryAfter keeps details JSON stable and bounded to one year.
func clampRetryAfter(seconds int) int {
	if seconds < 1 {
		return 1
	}
	maxSeconds := int(math.Max(1, 365*24*3600))
	return min(seconds, maxSeconds)
}
