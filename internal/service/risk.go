package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tabloy/keygate/internal/geoip"
	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

type RiskServiceConfig struct {
	Store              *store.Store
	Webhook            *WebhookService
	Logger             *slog.Logger
	Enabled            bool
	DefaultMode        string
	DecisionSampleRate float64
	HalfLife           time.Duration
	RefreshInterval    time.Duration
	EventRetention     time.Duration
	DecisionRetention  time.Duration
	MaxContextBytes    int
	RawIPInWebhooks    bool
	Enricher           geoip.Provider
	EnrichmentTTL      time.Duration
}

type RiskCache struct {
	bindings   []risk.PolicyBinding
	labels     []*model.RiskIPLabel
	guardrails []*model.RiskGuardrail
	loadedAt   time.Time
}

type RiskService struct {
	store             *store.Store
	webhook           *WebhookService
	logger            *slog.Logger
	enabled           bool
	defaultMode       string
	sampleRate        float64
	halfLife          time.Duration
	refreshInterval   time.Duration
	eventRetention    time.Duration
	decisionRetention time.Duration
	maxContextBytes   int
	rawIPInWebhooks   bool
	enricher          geoip.Provider
	enrichmentTTL     time.Duration

	cacheMu   sync.RWMutex
	refreshMu sync.Mutex
	cache     RiskCache
	obsCh     chan store.RiskObservation
	started   bool
	startMu   sync.Mutex
}

func NewRiskService(cfg RiskServiceConfig) *RiskService {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.DefaultMode == "" || !risk.IsValidMode(cfg.DefaultMode) {
		cfg.DefaultMode = risk.ModeObserve
	}
	if cfg.HalfLife <= 0 {
		cfg.HalfLife = 24 * time.Hour
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 5 * time.Second
	}
	if cfg.EventRetention <= 0 {
		cfg.EventRetention = 90 * 24 * time.Hour
	}
	if cfg.DecisionRetention <= 0 {
		cfg.DecisionRetention = 30 * 24 * time.Hour
	}
	if cfg.MaxContextBytes <= 0 {
		cfg.MaxContextBytes = 4096
	}
	if cfg.EnrichmentTTL <= 0 {
		cfg.EnrichmentTTL = 24 * time.Hour
	}
	return &RiskService{
		store: cfg.Store, webhook: cfg.Webhook, logger: cfg.Logger,
		enabled: cfg.Enabled, defaultMode: cfg.DefaultMode,
		sampleRate: cfg.DecisionSampleRate, halfLife: cfg.HalfLife,
		refreshInterval: cfg.RefreshInterval, eventRetention: cfg.EventRetention,
		decisionRetention: cfg.DecisionRetention, maxContextBytes: cfg.MaxContextBytes,
		rawIPInWebhooks: cfg.RawIPInWebhooks,
		enricher:        cfg.Enricher,
		enrichmentTTL:   cfg.EnrichmentTTL,
		obsCh:           make(chan store.RiskObservation, 2048),
	}
}

func (s *RiskService) Enabled() bool { return s != nil && s.enabled }
func (s *RiskService) DefaultMode() string {
	if s == nil {
		return risk.ModeObserve
	}
	return s.defaultMode
}

// Start launches the observation flusher and policy/retention loop.
// The service remains safe to use without Start in tests; observations
// are then dropped rather than blocking a request.
func (s *RiskService) Start(ctx context.Context) {
	if s == nil || !s.enabled {
		return
	}
	s.startMu.Lock()
	if s.started {
		s.startMu.Unlock()
		return
	}
	s.started = true
	s.startMu.Unlock()
	if err := s.RefreshCache(ctx); err != nil {
		s.logger.Warn("risk center cache load failed; starting with empty cache", "error", err)
	}
	go s.observationLoop(ctx)
	go s.maintenanceLoop(ctx)
	if s.enrichmentAvailable() {
		go s.enrichBackground(ctx, nil, 500)
	}
}

func (s *RiskService) observationLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]store.RiskObservation, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		observedIPs := make(map[string]struct{})
		for _, obs := range batch {
			if ip, ok := ippolicy.Normalize(obs.IPAddress); ok {
				observedIPs[ip] = struct{}{}
			}
		}
		if err := s.store.RecordRiskObservations(flushCtx, batch); err != nil {
			s.logger.Warn("risk observation flush failed", "count", len(batch), "error", err)
		} else if len(observedIPs) > 0 && s.enrichmentAvailable() {
			ips := make([]string, 0, len(observedIPs))
			for ip := range observedIPs {
				ips = append(ips, ip)
			}
			s.enrichProfiles(flushCtx, ips, 128)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case obs := <-s.obsCh:
					batch = append(batch, obs)
				default:
					flush()
					return
				}
			}
		case obs := <-s.obsCh:
			batch = append(batch, obs)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *RiskService) maintenanceLoop(ctx context.Context) {
	refreshTicker := time.NewTicker(s.refreshInterval)
	defer refreshTicker.Stop()
	housekeeping := time.NewTicker(time.Minute)
	defer housekeeping.Stop()
	pruneTicker := time.NewTicker(time.Hour)
	defer pruneTicker.Stop()
	var enrichTicker *time.Ticker
	var enrichC <-chan time.Time
	if s.enrichmentAvailable() {
		enrichTicker = time.NewTicker(5 * time.Minute)
		defer enrichTicker.Stop()
		enrichC = enrichTicker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-refreshTicker.C:
			if err := s.RefreshCache(ctx); err != nil {
				s.logger.Warn("risk center policy refresh failed", "error", err)
			}
		case <-housekeeping.C:
			if _, err := s.store.ExpireRiskRestrictions(ctx); err != nil {
				s.logger.Warn("risk restriction expiry failed", "error", err)
			}
			if _, err := s.store.DeleteExpiredRiskEscalations(ctx); err != nil {
				s.logger.Warn("risk escalation expiry failed", "error", err)
			}
		case <-enrichC:
			s.enrichBackground(ctx, nil, 500)
		case <-pruneTicker.C:
			if _, err := s.store.PruneRiskCenter(ctx, s.eventRetention, s.decisionRetention); err != nil {
				s.logger.Warn("risk center retention cleanup failed", "error", err)
			}
		}
	}
}

// RefreshCache reloads enabled policies and active IP labels. Invalid
// individual policy versions are skipped and logged; a load failure
// keeps the previous valid snapshot.
func (s *RiskService) RefreshCache(ctx context.Context) error {
	if s == nil || !s.enabled {
		return nil
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if s.store == nil {
		return errors.New("risk store is not configured")
	}
	bindings, err := s.store.ActiveRiskPolicyBindings(ctx)
	if err != nil {
		return err
	}
	valid := make([]risk.PolicyBinding, 0, len(bindings))
	for _, b := range bindings {
		if !risk.IsValidMode(b.Mode) || !risk.IsValidScope(b.ScopeType, b.ScopeID) {
			s.logger.Warn("risk policy skipped: invalid mode or scope", "policy_id", b.PolicyID)
			continue
		}
		rules, err := risk.NormalizeAndValidateRules(b.Rules)
		if err != nil {
			s.logger.Warn("risk policy skipped: invalid rules", "policy_id", b.PolicyID, "error", err)
			continue
		}
		b.Rules = rules
		valid = append(valid, b)
	}
	labels, err := s.store.ListActiveRiskIPLabels(ctx)
	if err != nil {
		return err
	}
	guardrails, err := s.store.ListRiskGuardrails(ctx, "")
	if err != nil {
		return err
	}
	s.cacheMu.Lock()
	s.cache = RiskCache{bindings: valid, labels: labels, guardrails: guardrails, loadedAt: time.Now().UTC()}
	s.cacheMu.Unlock()
	return nil
}

func (s *RiskService) ensureCache(ctx context.Context) {
	if s == nil || !s.enabled {
		return
	}
	s.cacheMu.RLock()
	fresh := !s.cache.loadedAt.IsZero() && time.Since(s.cache.loadedAt) < s.refreshInterval
	s.cacheMu.RUnlock()
	if fresh {
		return
	}
	if err := s.RefreshCache(ctx); err != nil {
		riskEngineErrors.Inc()
		s.logger.Warn("risk center cache refresh failed; using previous cache", "error", err)
	}
}

func (s *RiskService) enrichmentAvailable() bool {
	return s != nil && s.enricher != nil && s.enricher.Available()
}

// Close releases an optional memory-mapped GeoIP provider. It is safe to
// call more than once and never affects the risk service's database state.
func (s *RiskService) Close() error {
	if s == nil || s.enricher == nil {
		return nil
	}
	if closer, ok := s.enricher.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

func (s *RiskService) enrichBackground(parent context.Context, ips []string, limit int) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	s.enrichProfiles(ctx, ips, limit)
}

func (s *RiskService) enrichProfiles(ctx context.Context, ips []string, limit int) {
	if !s.enrichmentAvailable() {
		return
	}
	candidates, err := s.store.ListRiskIPsNeedingEnrichment(ctx, ips, limit)
	if err != nil {
		s.logger.Warn("risk IP enrichment candidate query failed; failing open", "error", err)
		return
	}
	if len(candidates) == 0 {
		return
	}
	now := time.Now().UTC()
	rows := make([]store.RiskIPEnrichment, 0, len(candidates))
	for _, ip := range candidates {
		result, _ := s.enricher.Lookup(ip)
		row := store.RiskIPEnrichment{
			IPAddress: ip, ClassificationSource: s.enricher.Source(),
			EnrichedAt: now, EnrichmentExpiresAt: now.Add(s.enrichmentTTL),
		}
		if result.ASN != "" {
			row.ASN = result.ASN
		}
		if result.Organization != "" {
			row.Organization = result.Organization
		}
		if result.CountryCode != "" {
			row.CountryCode = result.CountryCode
		}
		if result.Region != "" {
			row.Region = result.Region
		}
		row.IsHosting, row.IsProxy, row.IsVPN, row.IsTor = result.IsHosting, result.IsProxy, result.IsVPN, result.IsTor
		rows = append(rows, row)
	}
	if err := s.store.ApplyRiskIPEnrichments(ctx, rows); err != nil {
		s.logger.Warn("risk IP enrichment update failed; failing open", "count", len(rows), "error", err)
	}
}

func (s *RiskService) effectiveRules(req RiskCheckRequest) ([]risk.EffectiveRule, []*model.RiskIPLabel, error) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	selected := make([]risk.PolicyBinding, 0, len(s.cache.bindings))
	for _, b := range s.cache.bindings {
		switch b.ScopeType {
		case risk.ScopeSystem:
			selected = append(selected, b)
		case risk.ScopeProduct:
			if b.ScopeID == req.ProductID {
				selected = append(selected, b)
			}
		case risk.ScopePlan:
			if b.ScopeID == req.PlanID {
				selected = append(selected, b)
			}
		case risk.ScopeLicense:
			if b.ScopeID == req.LicenseID {
				selected = append(selected, b)
			}
		}
	}
	if len(selected) == 0 {
		return nil, s.cache.labels, nil
	}
	rules, err := risk.CompileEffectiveRules(selected)
	return rules, s.cache.labels, err
}

func scopedLabels(labels []*model.RiskIPLabel, req RiskCheckRequest, ip string) (trusted, shared bool) {
	if ip == "" {
		return false, false
	}
	for _, l := range labels {
		switch l.ScopeType {
		case risk.ScopeSystem:
		case risk.ScopeProduct:
			if l.ScopeID != req.ProductID {
				continue
			}
		case risk.ScopePlan:
			if l.ScopeID != req.PlanID {
				continue
			}
		case risk.ScopeLicense:
			if l.ScopeID != req.LicenseID {
				continue
			}
		default:
			continue
		}
		if !ippolicy.Contains(l.CIDR, ip) {
			continue
		}
		if l.Label == "trusted_egress" {
			trusted = true
		}
		if l.Label == "shared_nat" {
			shared = true
		}
	}
	return trusted, shared
}

// RiskCheckRequest is the sanitized SDK request context used by the
// risk center. It contains no License Key, token, email or peer IP.
type RiskCheckRequest struct {
	LicenseID               string
	ProductID               string
	PlanID                  string
	LicenseCreated          time.Time
	LicenseFirstActivatedAt *time.Time
	LicenseStatus           string
	LicenseValidUntil       *time.Time
	Operation               string
	IPAddress               string
	DeviceRef               string
	DeviceSeatMode          bool
	ClientVersion           string
}

func (s *RiskService) Enforce(ctx context.Context, req RiskCheckRequest) error {
	if s == nil || !s.enabled {
		return nil
	}
	if req.Operation == risk.OperationDeactivate || req.Operation == risk.OperationFloatingCheckin {
		return nil
	}
	if req.ClientVersion == "" {
		req.ClientVersion = risk.ClientVersionFromContext(ctx)
	}
	start := time.Now()
	defer func() { riskEvaluationDuration.Observe(time.Since(start).Seconds()) }()
	if ip, ok := ippolicy.Normalize(req.IPAddress); ok {
		req.IPAddress = ip
	}
	deviceSubject := ""
	if req.ProductID != "" && req.DeviceRef != "" {
		deviceSubject = req.ProductID + ":" + req.DeviceRef
	}
	restrictions, err := s.store.ActiveRiskRestrictionsFor(ctx, req.LicenseID, req.IPAddress, deviceSubject, "", time.Now().UTC())
	if err != nil {
		riskEngineErrors.Inc()
		s.logger.Warn("risk restriction lookup failed; failing open", "error", err)
	} else if restriction := strongestRestriction(restrictions, req.Operation); restriction != nil {
		decision := restrictionDecision(restriction.Action)
		s.recordRestrictionDecision(ctx, req, decision, restriction)
		s.enqueueObservation(req, model.IPOutcomeBlocked)
		riskEvaluationsTotal.WithLabelValues(decision).Inc()
		return riskErrorForRestriction(restriction)
	}

	s.ensureCache(ctx)
	effective, labels, err := s.effectiveRules(req)
	if err != nil {
		riskEngineErrors.Inc()
		s.logger.Warn("risk rule compilation failed; failing open", "error", err)
		riskEvaluationsTotal.WithLabelValues("error").Inc()
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		return nil
	}
	if len(effective) == 0 {
		riskEvaluationsTotal.WithLabelValues("allow").Inc()
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		s.recordSampledAllow(ctx, req, 0, 0, time.Since(start))
		return nil
	}

	windows := make([]string, 0, len(effective))
	ruleKeys := make([]string, 0, len(effective))
	for _, er := range effective {
		windows = append(windows, er.Rule.Window)
		ruleKeys = append(ruleKeys, er.Rule.RuleKey)
	}
	metrics, err := s.store.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: req.LicenseID, ProductID: req.ProductID, PlanID: req.PlanID,
		IPAddress: req.IPAddress, DeviceRef: req.DeviceRef, ClientVersion: req.ClientVersion,
		LicenseCreated: req.LicenseCreated, DeviceSeatMode: req.DeviceSeatMode,
		Windows: windows, RuleKeys: ruleKeys,
	})
	if err != nil {
		riskEngineErrors.Inc()
		s.logger.Warn("risk metrics query failed; failing open", "error", err)
		riskEvaluationsTotal.WithLabelValues("error").Inc()
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		return nil
	}
	trusted, shared := scopedLabels(labels, req, req.IPAddress)
	// The store also reads active labels; use either source because the
	// in-process cache can be a few seconds behind an admin edit.
	for _, m := range metrics {
		if v, ok := m["is_trusted_egress"].(bool); ok && v {
			trusted = true
		}
		if v, ok := m["is_shared_network"].(bool); ok && v {
			shared = true
		}
	}
	ageMinutes := 0
	if !req.LicenseCreated.IsZero() {
		ageMinutes = max(0, int(time.Since(req.LicenseCreated).Minutes()))
	}
	result := risk.EvaluateRules(effective, metrics, req.Operation, trusted, shared, ageMinutes)
	if len(result.Matches) == 0 {
		riskEvaluationsTotal.WithLabelValues("allow").Inc()
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		s.recordSampledAllow(ctx, req, 0, 0, time.Since(start))
		return nil
	}
	scoreBefore := 0
	if req.LicenseID != "" {
		if st, err := s.store.ListLicenseRiskState(ctx, req.LicenseID); err == nil {
			scoreBefore = st.RiskScore
		}
	}
	guardrail := s.effectiveRiskGuardrail(req.ProductID, req.PlanID, req.LicenseID)
	responseDetails := s.applyRiskResponseLadder(ctx, req, &result, guardrail, time.Now().UTC())
	recorded, err := s.recordEvaluation(ctx, req, result, effective, metrics, scoreBefore, time.Since(start), responseDetails)
	if err != nil {
		riskEngineErrors.Inc()
		s.logger.Warn("risk evaluation persistence failed; continuing with evaluated decision", "error", err)
	}
	for _, ev := range recorded {
		if !ev.Created || ev.Event == nil {
			continue
		}
		riskEventsCreated.WithLabelValues(ev.Event.Severity, ev.Event.Category).Inc()
		if s.webhook != nil && result.Decision != risk.DecisionObserve {
			s.dispatchEventWebhook(ctx, ev.Event)
		}
	}
	riskEvaluationsTotal.WithLabelValues(result.Decision).Inc()

	switch result.Decision {
	case risk.DecisionObserve, risk.DecisionNotify:
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		return nil
	case risk.DecisionThrottle:
		s.enqueueObservation(req, model.IPOutcomeBlocked)
		retryAfter := ruleRetryAfter(result)
		return apperr.WithDetails(
			apperr.New(429, "RISK_THROTTLED", "too many requests; retry later"),
			map[string]any{"retry_after": retryAfter},
		)
	case risk.DecisionRequireReview:
		s.enqueueObservation(req, model.IPOutcomeBlocked)
		return apperr.New(403, "LICENSE_UNDER_REVIEW", "this license requires review before this action")
	case risk.DecisionBlock, risk.DecisionRestrict:
		s.enqueueObservation(req, model.IPOutcomeBlocked)
		return apperr.New(403, "LICENSE_RESTRICTED", "license use is temporarily restricted")
	default:
		s.enqueueObservation(req, model.IPOutcomeAllowed)
		return nil
	}
}

func (s *RiskService) recordEvaluation(ctx context.Context, req RiskCheckRequest, result risk.EvaluationResult, effective []risk.EffectiveRule, metrics risk.MetricsByWindow, scoreBefore int, elapsed time.Duration, responseDetails map[string]riskMatchResponse) ([]store.RecordedRiskEvent, error) {
	hits := make([]store.RiskHitRecord, 0, len(result.Matches))
	ruleKeys := make([]string, 0, len(result.Matches))
	for _, m := range result.Matches {
		ruleKeys = append(ruleKeys, m.Rule.Rule.RuleKey)
		context := map[string]any{
			"operation": req.Operation, "window": m.Rule.Rule.Window,
			"actions": m.Actions, "metrics": metrics[m.Rule.Rule.Window],
			"policy_name": m.Rule.PolicyName, "scope_type": m.Rule.ScopeType,
			"scope_id": m.Rule.ScopeID,
		}
		if detail, ok := responseDetails[riskMatchResponseKey(m)]; ok {
			if detail.RawDecision != "" && detail.RawDecision != m.Decision {
				context["raw_decision"] = detail.RawDecision
			}
			if detail.EscalationTier > 0 {
				context["escalation_tier"] = detail.EscalationTier
				context["violation_count"] = detail.ViolationCount
			}
			if detail.ResetAt != nil {
				context["escalation_reset_at"] = detail.ResetAt.UTC().Format(time.RFC3339)
			}
			if detail.GuardrailApplied {
				context["guardrail_applied"] = true
				context["guardrail_reason"] = detail.GuardrailReason
			}
			if detail.RestrictionID != "" {
				context["restriction_id"] = detail.RestrictionID
				context["restriction_created"] = detail.RestrictionCreated
			}
		}
		hits = append(hits, store.RiskHitRecord{
			RuleKey: m.Rule.Rule.RuleKey, Category: riskCategory(m.Rule.Rule.RuleKey),
			Severity: m.Rule.Rule.Severity, Decision: m.Decision,
			ReasonCode: m.Reason, PolicyID: m.Rule.PolicyID,
			PolicyVersionID: m.Rule.PolicyVersionID,
			InternalReason:  m.Rule.PolicyName + " (" + m.Rule.ScopeType + "): " + m.Rule.Rule.RuleKey,
			ScoreDelta:      m.ScoreDelta,
			Context:         s.boundedContext(context),
		})
	}
	scoreAfter := min(100, scoreBefore+result.ScoreDelta)
	traceID := traceIDFromContext(ctx)
	return s.store.RecordRiskEvaluation(ctx, store.RiskEvaluationRecord{
		TraceID: traceID, LicenseID: req.LicenseID, ProductID: req.ProductID,
		DeviceRef: req.DeviceRef, IPAddress: req.IPAddress, Operation: req.Operation,
		Decision: result.Decision, ReasonCode: result.Reason,
		ScoreBefore: scoreBefore, ScoreAfter: scoreAfter,
		DurationMS: int(elapsed.Milliseconds()), MatchedRuleKeys: ruleKeys,
		Hits: hits, RecordDecision: true, HalfLife: s.halfLife,
	})
}

func riskCategory(ruleKey string) string {
	if def, ok := risk.LookupRule(ruleKey); ok {
		return def.Category
	}
	return "custom"
}

func (s *RiskService) boundedContext(in map[string]any) map[string]any {
	body, err := json.Marshal(in)
	if err == nil && len(body) <= s.maxContextBytes {
		return in
	}
	safe := map[string]any{}
	for _, key := range []string{"operation", "window", "policy_name", "scope_type", "scope_id"} {
		if v, ok := in[key]; ok {
			safe[key] = v
		}
	}
	return safe
}

func (s *RiskService) recordSampledAllow(ctx context.Context, req RiskCheckRequest, before, after int, elapsed time.Duration) {
	if s.sampleRate <= 0 || rand.Float64() > s.sampleRate {
		return
	}
	_ = s.store.RecordRiskDecision(ctx, &model.RiskDecision{
		TraceID: traceIDFromContext(ctx), LicenseID: req.LicenseID, ProductID: req.ProductID,
		Operation: req.Operation, Decision: risk.DecisionObserve, ReasonCode: "ALLOW",
		ScoreBefore: before, ScoreAfter: after, IPAddress: req.IPAddress, DeviceRef: req.DeviceRef,
		DurationMS: int(elapsed.Milliseconds()), Sampled: true,
	})
}

func (s *RiskService) recordRestrictionDecision(ctx context.Context, req RiskCheckRequest, decision string, r *model.RiskRestriction) {
	_ = s.store.RecordRiskDecision(ctx, &model.RiskDecision{
		TraceID: traceIDFromContext(ctx), LicenseID: req.LicenseID, ProductID: req.ProductID,
		Operation: req.Operation, Decision: decision, ReasonCode: "RISK_RESTRICTION",
		IPAddress: req.IPAddress, DeviceRef: req.DeviceRef,
	})
}

func (s *RiskService) enqueueObservation(req RiskCheckRequest, outcome string) {
	if s == nil || !s.enabled {
		return
	}
	select {
	case s.obsCh <- store.RiskObservation{
		LicenseID: req.LicenseID, ProductID: req.ProductID, IPAddress: req.IPAddress,
		DeviceRef: req.DeviceRef, Operation: req.Operation, Outcome: outcome, At: time.Now().UTC(),
	}:
	default:
		s.logger.Warn("risk observation queue full; dropping sample")
	}
}

// RecordAuthFailure queues the IP signal for failed key/activation
// attempts. The existing brute-force protection remains the hard
// limiter; the risk center uses this for rolling burst rules.
func (s *RiskService) RecordAuthFailure(ip string) {
	if s == nil || !s.enabled {
		return
	}
	s.enqueueObservation(RiskCheckRequest{Operation: risk.OperationAuthFailure, IPAddress: ip}, model.IPOutcomeFailed)
}

// RecordDeviceTransferObservation records a device-release outcome for
// asynchronous profile aggregation. The device-transfer policy itself
// enforces synchronously; this observation only enriches risk signals.
func (s *RiskService) RecordDeviceTransferObservation(req RiskCheckRequest, outcome string) {
	if s == nil || !s.enabled {
		return
	}
	req.Operation = risk.OperationDeactivate
	s.enqueueObservation(req, outcome)
}

func strongestRestriction(list []*model.RiskRestriction, operation string) *model.RiskRestriction {
	var best *model.RiskRestriction
	bestRank := 0
	for _, r := range list {
		if !risk.ActionApplies(r.Action, operation) {
			continue
		}
		decision := restrictionDecision(r.Action)
		rank := risk.DecisionRank(decision)
		if rank > bestRank {
			best, bestRank = r, rank
		}
	}
	return best
}

func restrictionDecision(action string) string {
	switch action {
	case "throttle":
		return risk.DecisionThrottle
	case "require_review":
		return risk.DecisionRequireReview
	case "block_activation", "block_seat_claim", "block_verify", "block_download":
		return risk.DecisionBlock
	default:
		return risk.DecisionObserve
	}
}

func riskErrorForRestriction(r *model.RiskRestriction) *apperr.AppError {
	switch restrictionDecision(r.Action) {
	case risk.DecisionThrottle:
		seconds := int(math.Ceil(time.Until(r.ExpiresAt).Seconds()))
		seconds = max(1, min(60, seconds))
		return apperr.WithDetails(
			apperr.New(429, "RISK_THROTTLED", "too many requests; retry later"),
			map[string]any{"retry_after": seconds},
		)
	case risk.DecisionRequireReview:
		return apperr.New(403, "LICENSE_UNDER_REVIEW", "this license requires review before this action")
	default:
		return apperr.New(403, "LICENSE_RESTRICTED", "license use is temporarily restricted")
	}
}

func ruleRetryAfter(result risk.EvaluationResult) int {
	seconds := 60
	for _, m := range result.Matches {
		if m.Decision != risk.DecisionThrottle {
			continue
		}
		if d, err := time.ParseDuration(m.Rule.Rule.Cooldown); err == nil && d > 0 {
			seconds = max(1, int(d.Seconds()))
		}
	}
	return min(seconds, 3600)
}

// DispatchAdminEvent sends a risk-workflow webhook without exposing
// raw IPs, contact data, credentials or free-form investigation notes.
// It is safe to call when the risk engine is disabled: the admin
// workflow still exists, and delivery failures never fail the request.
func (s *RiskService) DispatchAdminEvent(ctx context.Context, event, productID string, data map[string]any) {
	if s == nil || s.webhook == nil || strings.TrimSpace(productID) == "" {
		return
	}
	s.webhook.Dispatch(context.WithoutCancel(ctx), productID, event, sanitizeRiskWebhookData(data))
}

func sanitizeRiskWebhookData(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for key, value := range data {
		normalized := strings.ToLower(strings.TrimSpace(key))
		switch normalized {
		case "ip_address", "peer_ip", "raw_ip", "email", "license_key", "token",
			"password", "secret", "internal_reason", "context", "subject_id",
			"reason", "note", "title", "summary", "resolution":
			continue
		}
		if nested, ok := value.(map[string]any); ok {
			out[key] = sanitizeRiskWebhookData(nested)
			continue
		}
		out[key] = value
	}
	return out
}

func (s *RiskService) dispatchEventWebhook(ctx context.Context, ev *model.RiskEvent) {
	if s.webhook == nil || ev == nil {
		return
	}
	payload := map[string]any{
		"event_id": ev.ID, "license_id": ev.LicenseID, "product_id": ev.ProductID,
		"severity": ev.Severity, "rule_key": ev.RuleKey, "decision": ev.Decision,
		"score_delta": ev.ScoreDelta, "occurred_at": ev.LastSeenAt.UTC().Format(time.RFC3339),
	}
	if ev.DeviceRef != "" {
		payload["device_ref"] = ev.DeviceRef
	}
	if s.rawIPInWebhooks && ev.IPAddress != "" {
		payload["ip_address"] = ev.IPAddress
	} else if ev.IPAddress != "" {
		sum := sha256.Sum256([]byte(ev.IPAddress + "|" + ev.ProductID))
		payload["ip_hash"] = hex.EncodeToString(sum[:8])
	}
	productID := ev.ProductID
	go s.webhook.Dispatch(context.WithoutCancel(ctx), productID, "risk.event.created", payload)
}

func traceIDFromContext(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value("trace_id").(string); ok && v != "" {
			return v
		}
	}
	return uuid.NewString()
}

// RecheckLicense recomputes a license's derived risk state using the
// configured score half-life. It never changes the license lifecycle.
func (s *RiskService) RecheckLicense(ctx context.Context, licenseID string) (*model.LicenseRiskState, error) {
	if s == nil || s.store == nil {
		return nil, apperr.BadRequest("risk center is not configured")
	}
	return s.store.RecomputeLicenseRiskState(ctx, licenseID, s.halfLife)
}

// MaxContextBytes is the deployment's bound for risk context JSON.
func (s *RiskService) MaxContextBytes() int {
	if s == nil || s.maxContextBytes <= 0 {
		return 4096
	}
	return s.maxContextBytes
}

// AssessSignal evaluates an accepted custom signal against the current
// policy cache and records any matching events. It never enforces an
// action on the caller: custom signals are inputs to policy, not
// commands. Errors are returned for logging only; the signal itself is
// already durable.
func (s *RiskService) AssessSignal(ctx context.Context, req RiskCheckRequest, onlyRuleKey string) error {
	if s == nil || !s.enabled {
		return nil
	}
	if req.ClientVersion == "" {
		req.ClientVersion = risk.ClientVersionFromContext(ctx)
	}
	start := time.Now()
	defer func() { riskEvaluationDuration.Observe(time.Since(start).Seconds()) }()
	s.ensureCache(ctx)
	effective, labels, err := s.effectiveRules(req)
	if err != nil {
		riskEngineErrors.Inc()
		return err
	}
	if onlyRuleKey != "" {
		filtered := make([]risk.EffectiveRule, 0, 1)
		for _, er := range effective {
			if er.Rule.RuleKey == onlyRuleKey {
				filtered = append(filtered, er)
			}
		}
		effective = filtered
	}
	if len(effective) == 0 {
		return nil
	}
	windows := make([]string, 0, len(effective))
	ruleKeys := make([]string, 0, len(effective))
	for _, er := range effective {
		windows = append(windows, er.Rule.Window)
		ruleKeys = append(ruleKeys, er.Rule.RuleKey)
	}
	metrics, err := s.store.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: req.LicenseID, ProductID: req.ProductID, PlanID: req.PlanID,
		IPAddress: req.IPAddress, DeviceRef: req.DeviceRef, ClientVersion: req.ClientVersion,
		LicenseCreated: req.LicenseCreated, DeviceSeatMode: req.DeviceSeatMode,
		Windows: windows, RuleKeys: ruleKeys,
	})
	if err != nil {
		riskEngineErrors.Inc()
		return err
	}
	trusted, shared := scopedLabels(labels, req, req.IPAddress)
	for _, m := range metrics {
		if v, ok := m["is_trusted_egress"].(bool); ok && v {
			trusted = true
		}
		if v, ok := m["is_shared_network"].(bool); ok && v {
			shared = true
		}
	}
	ageMinutes := 0
	if !req.LicenseCreated.IsZero() {
		ageMinutes = max(0, int(time.Since(req.LicenseCreated).Minutes()))
	}
	result := risk.EvaluateRules(effective, metrics, req.Operation, trusted, shared, ageMinutes)
	if len(result.Matches) == 0 {
		return nil
	}
	scoreBefore := 0
	if req.LicenseID != "" {
		if st, err := s.store.ListLicenseRiskState(ctx, req.LicenseID); err == nil {
			scoreBefore = st.RiskScore
		}
	}
	recorded, err := s.recordEvaluation(ctx, req, result, effective, metrics, scoreBefore, time.Since(start), nil)
	if err != nil {
		riskEngineErrors.Inc()
		return err
	}
	for _, ev := range recorded {
		if ev.Created && ev.Event != nil && s.webhook != nil && result.Decision != risk.DecisionObserve {
			s.dispatchEventWebhook(ctx, ev.Event)
		}
	}
	return nil
}

// SimulateInput is an admin-only dry run. Supplying PolicyID simulates
// that policy's active version; otherwise Rules/Mode are used directly.
type SimulateInput struct {
	PolicyID      string
	Mode          string
	Rules         []risk.Rule
	ScopeType     string
	ScopeID       string
	LicenseID     string
	ProductID     string
	PlanID        string
	Operation     string
	IPAddress     string
	DeviceRef     string
	ClientVersion string
	Metrics       map[string]any
}

type SimulateResult struct {
	Evaluation    risk.EvaluationResult `json:"evaluation"`
	Effective     []risk.EffectiveRule  `json:"effective_rules"`
	Metrics       risk.MetricsByWindow  `json:"metrics"`
	TrustedEgress bool                  `json:"is_trusted_egress"`
	SharedNetwork bool                  `json:"is_shared_network"`
}

func (s *RiskService) Simulate(ctx context.Context, in SimulateInput) (*SimulateResult, error) {
	if s == nil || s.store == nil {
		return nil, apperr.BadRequest("risk center is not configured")
	}
	var effective []risk.EffectiveRule
	if in.PolicyID != "" {
		p, err := s.store.FindRiskPolicy(ctx, in.PolicyID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, apperr.NotFound("RISK_POLICY", in.PolicyID)
			}
			return nil, apperr.Internal(err)
		}
		if p.ActiveVersion == nil {
			return nil, apperr.BadRequest("policy has no active version")
		}
		mode := p.ActiveVersion.Mode
		if in.Mode != "" {
			if !risk.IsValidMode(in.Mode) {
				return nil, apperr.BadRequest("invalid policy mode")
			}
			mode = in.Mode
		}
		rules := p.ActiveVersion.Rules
		if len(in.Rules) > 0 {
			rules = in.Rules
		}
		normalized, err := risk.NormalizeAndValidateRules(rules)
		if err != nil {
			return nil, apperr.BadRequest(err.Error())
		}
		compiled, err := risk.CompileEffectiveRules([]risk.PolicyBinding{{
			PolicyID: p.ID, PolicyVersionID: p.ActiveVersion.ID, PolicyName: p.Name,
			ScopeType: p.ScopeType, ScopeID: p.ScopeID, Priority: p.Priority,
			Mode: mode, Rules: normalized, UpdatedAt: p.UpdatedAt,
		}})
		if err != nil {
			return nil, apperr.BadRequest(err.Error())
		}
		effective = compiled
	} else if len(in.Rules) > 0 {
		mode := in.Mode
		if mode == "" {
			mode = s.defaultMode
		}
		normalized, err := risk.NormalizeAndValidateRules(in.Rules)
		if err != nil {
			return nil, apperr.BadRequest(err.Error())
		}
		scopeType, scopeID := in.ScopeType, in.ScopeID
		if scopeType == "" {
			scopeType = risk.ScopeLicense
		}
		if scopeID == "" {
			scopeID = in.LicenseID
		}
		compiled, err := risk.CompileEffectiveRules([]risk.PolicyBinding{{
			PolicyID: "simulation", PolicyVersionID: "simulation", PolicyName: "Simulation",
			ScopeType: scopeType, ScopeID: scopeID, Mode: mode, Rules: normalized, UpdatedAt: time.Now(),
		}})
		if err != nil {
			return nil, apperr.BadRequest(err.Error())
		}
		effective = compiled
	} else {
		if in.LicenseID == "" {
			return nil, apperr.BadRequest("license_id is required when policy_id/rules are omitted")
		}
		lic, err := s.store.FindLicenseByID(ctx, in.LicenseID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, apperr.NotFound("LICENSE", in.LicenseID)
			}
			return nil, apperr.Internal(err)
		}
		if in.ProductID == "" {
			in.ProductID = lic.ProductID
		}
		if in.PlanID == "" {
			in.PlanID = lic.PlanID
		}
		s.ensureCache(ctx)
		var errCompile error
		effective, _, errCompile = s.effectiveRules(RiskCheckRequest{
			LicenseID: in.LicenseID, ProductID: in.ProductID,
		})
		if errCompile != nil {
			return nil, apperr.Internal(errCompile)
		}
	}
	operation := in.Operation
	if operation == "" {
		operation = risk.OperationVerify
	}
	// Load the license when supplied so age and seat mode are accurate.
	var created time.Time
	seatMode := false
	if in.LicenseID != "" {
		if lic, err := s.store.FindLicenseByID(ctx, in.LicenseID); err == nil {
			created = lic.CreatedAt
			seatMode = lic.UsesDeviceSeats()
			if in.ProductID == "" {
				in.ProductID = lic.ProductID
			}
			if in.PlanID == "" {
				in.PlanID = lic.PlanID
			}
		}
	}
	windows := make([]string, 0, len(effective))
	ruleKeys := make([]string, 0, len(effective))
	for _, er := range effective {
		windows = append(windows, er.Rule.Window)
		ruleKeys = append(ruleKeys, er.Rule.RuleKey)
	}
	metrics, err := s.store.RiskMetricsFor(ctx, store.RiskMetricQuery{
		LicenseID: in.LicenseID, ProductID: in.ProductID, PlanID: in.PlanID,
		IPAddress: in.IPAddress, DeviceRef: in.DeviceRef, ClientVersion: in.ClientVersion,
		LicenseCreated: created, DeviceSeatMode: seatMode, Windows: windows, RuleKeys: ruleKeys,
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if len(windows) == 0 {
		for _, w := range []string{"5m", "15m", "1h", "24h", "7d"} {
			if metrics[w] == nil {
				metrics[w] = map[string]any{}
			}
		}
	}
	if len(in.Metrics) > 0 {
		for _, m := range metrics {
			for k, v := range in.Metrics {
				m[k] = v
			}
		}
	}
	trusted, shared := false, false
	if ip, ok := ippolicy.Normalize(in.IPAddress); ok {
		labels, _ := s.store.ListActiveRiskIPLabels(ctx)
		trusted, shared = scopedLabels(labels, RiskCheckRequest{LicenseID: in.LicenseID, ProductID: in.ProductID, PlanID: in.PlanID}, ip)
	}
	age := 0
	if !created.IsZero() {
		age = max(0, int(time.Since(created).Minutes()))
	}
	result := risk.EvaluateRules(effective, metrics, operation, trusted, shared, age)
	return &SimulateResult{Evaluation: result, Effective: effective, Metrics: metrics, TrustedEgress: trusted, SharedNetwork: shared}, nil
}
