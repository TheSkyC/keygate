package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
)

type EntitlementService struct {
	store  *store.Store
	logger *slog.Logger
	risk   *RiskService
}

func NewEntitlementService(s *store.Store, logger *slog.Logger) *EntitlementService {
	return &EntitlementService{store: s, logger: logger}
}

func (s *EntitlementService) SetRisk(r *RiskService) { s.risk = r }

type CheckInput struct {
	LicenseKey string
	Feature    string // optional: check specific feature only
	ProductID  string
	IPAddress  string
	PeerIP     string
}

type CheckResult struct {
	Licensed bool                     `json:"licensed"`
	Status   string                   `json:"status"`
	PlanID   string                   `json:"plan_id"`
	PlanName string                   `json:"plan_name"`
	Features map[string]FeatureStatus `json:"features"`
}

type FeatureStatus struct {
	Enabled   bool   `json:"enabled"`
	ValueType string `json:"value_type"`
	Value     string `json:"value"`
	Used      *int64 `json:"used,omitempty"`
	Limit     *int64 `json:"limit,omitempty"`
	Remaining *int64 `json:"remaining,omitempty"`
	Period    string `json:"period,omitempty"`
	ResetsAt  string `json:"resets_at,omitempty"`
}

func (s *EntitlementService) Check(ctx context.Context, in CheckInput) (out *CheckResult, err error) {
	in.IPAddress = normalizeRequestIP(in.IPAddress)
	// Public SDK endpoint: a 404 for any inaccessible license closes
	// the existence-oracle. We use usabilityRequired=true so the
	// suspended/revoked/expired status strings never escape this
	// service — callers see "not found" instead.
	lic, err := loadLicenseForSDK(ctx, s.store, in.LicenseKey, in.ProductID, "", true)
	if err != nil {
		return nil, err
	}
	if err := enforcePublicAccess(ctx, s.store, s.logger, s.risk, lic, store.LicenseIPUsageInput{
		LicenseID: lic.ID, Action: model.IPActionEntitlement,
		IPAddress: in.IPAddress, PeerIP: in.PeerIP,
	}, risk.OperationEntitlement); err != nil {
		return nil, err
	}
	defer func() {
		outcome, reason := model.IPOutcomeAllowed, ""
		if err != nil {
			outcome, reason = model.IPOutcomeFailed, auditAppErrorCode(err)
		}
		recordLicenseIPDecision(ctx, s.store, s.logger, store.LicenseIPUsageInput{
			LicenseID: lic.ID, Action: model.IPActionEntitlement,
			IPAddress: in.IPAddress, PeerIP: in.PeerIP,
		}, outcome, reason)
	}()

	// Only "active" or "trialing" reach this point. The status field
	// is kept in the response for SDK clients that key off it, but
	// it can never reveal a sensitive lifecycle state — those have
	// already been folded into the 404 above.
	planName := ""
	planID := ""
	if lic.Plan != nil {
		planName = lic.Plan.Name
		planID = lic.Plan.ID
	}

	result := &CheckResult{
		Licensed: true,
		Status:   lic.Status,
		PlanID:   planID,
		PlanName: planName,
		Features: make(map[string]FeatureStatus),
	}

	// Plan entitlements with the license's addons merged in. A bare plan
	// still gets its addons' features.
	ents, err := LicenseFeatures(ctx, s.store, lic)
	if err != nil {
		return nil, err
	}

	for _, e := range ents {
		if in.Feature != "" && e.Feature != in.Feature {
			continue
		}

		fs := FeatureStatus{
			ValueType: e.ValueType,
			Value:     e.Value,
			Enabled:   true,
		}

		switch e.ValueType {
		case "bool", "flag":
			fs.Enabled = featureEnabled(e)
		case "quota":
			limit, err := quotaLimit(e)
			if err != nil {
				// Only this feature is off: one bad value must not fail
				// the whole check and take every other feature with it.
				s.logger.Error("entitlements: quota value unreadable; feature reported off",
					"license_id", lic.ID, "error", err)
				fs.Enabled = false
				break
			}
			period := e.QuotaPeriod
			if period == "" {
				period = "monthly"
			}
			periodKey := store.CurrentPeriodKey(period)
			used, err := periodUsage(ctx, s.store, lic.ID, e.Feature, period, periodKey)
			if err != nil {
				return nil, err
			}
			remaining := quotaRemaining(limit, used)
			fs.Used = &used
			fs.Limit = &limit
			fs.Remaining = &remaining
			fs.Period = period
			fs.ResetsAt = nextPeriodReset(period)
		}

		result.Features[e.Feature] = fs
	}

	return result, nil
}

func nextPeriodReset(period string) string {
	now := time.Now().UTC()
	switch period {
	case "hourly":
		return now.Truncate(time.Hour).Add(time.Hour).Format(time.RFC3339)
	case "daily":
		return time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	case "monthly":
		return time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	case "yearly":
		return time.Date(now.Year()+1, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	default:
		return ""
	}
}
