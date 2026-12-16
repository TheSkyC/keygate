package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

var (
	ErrRiskEventNotFound = errors.New("risk event not found")
	ErrRiskEventState    = errors.New("risk event state does not allow this action")
	ErrRiskCaseNotFound  = errors.New("risk case not found")
)

type RiskHitRecord struct {
	RuleKey         string
	Category        string
	Severity        string
	Decision        string
	ReasonCode      string
	PolicyID        string
	PolicyVersionID string
	InternalReason  string
	ScoreDelta      int
	Context         map[string]any
}

type RiskEvaluationRecord struct {
	TraceID         string
	LicenseID       string
	ProductID       string
	ActivationID    string
	DeviceSeatID    string
	DeviceRef       string
	IPAddress       string
	Operation       string
	Decision        string
	ReasonCode      string
	ScoreBefore     int
	ScoreAfter      int
	DurationMS      int
	MatchedRuleKeys []string
	Hits            []RiskHitRecord
	RecordDecision  bool
	HalfLife        time.Duration
}

type RecordedRiskEvent struct {
	Event   *model.RiskEvent `json:"event"`
	Created bool             `json:"created"`
}

// RecordRiskEvaluation persists rule-hit events, their first signal,
// a decision trace, and the derived license risk state. An existing
// open/acknowledged event with the same rule/policy/subject key is
// merged rather than duplicated.
func (s *Store) RecordRiskEvaluation(ctx context.Context, rec RiskEvaluationRecord) ([]RecordedRiskEvent, error) {
	now := time.Now().UTC()
	if rec.IPAddress != "" {
		rec.IPAddress, _ = ippolicy.Normalize(rec.IPAddress)
	}
	recorded := make([]RecordedRiskEvent, 0, len(rec.Hits))
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		for _, hit := range rec.Hits {
			subject := rec.LicenseID
			if subject == "" {
				subject = rec.IPAddress
			}
			if subject == "" {
				subject = deviceScopeID(rec.ProductID, rec.DeviceRef)
			}
			dedupeKey := hit.RuleKey + "|" + hit.PolicyVersionID + "|" + subject
			ev := model.RiskEvent{
				ID: uuid.NewString(), LicenseID: rec.LicenseID, ProductID: rec.ProductID,
				ActivationID: rec.ActivationID, DeviceSeatID: rec.DeviceSeatID,
				DeviceRef: rec.DeviceRef, IPAddress: rec.IPAddress,
				PolicyID: hit.PolicyID, PolicyVersionID: hit.PolicyVersionID,
				RuleKey: hit.RuleKey, Category: hit.Category, Severity: hit.Severity,
				Status: "open", Decision: hit.Decision, ScoreDelta: hit.ScoreDelta,
				ReasonCode: hit.ReasonCode, InternalReason: hit.InternalReason,
				Context: cloneRiskContext(hit.Context), DedupeKey: dedupeKey,
				Occurrences: 1, FirstSeenAt: now, LastSeenAt: now,
				CreatedAt: now, UpdatedAt: now,
			}
			created, merged := false, false
			for attempt := 0; attempt < 3 && !created && !merged; attempt++ {
				res, err := tx.NewInsert().Model(&ev).On("CONFLICT DO NOTHING").Exec(ctx)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n > 0 {
					created = true
					break
				}
				var existing model.RiskEvent
				err = tx.NewSelect().Model(&existing).
					Where("dedupe_key = ? AND status IN ('open','acknowledged')", dedupeKey).
					For("UPDATE").Scan(ctx)
				if errors.Is(err, sql.ErrNoRows) {
					// The open event was resolved between the conflict
					// check and this read. Retry the insert.
					continue
				}
				if err != nil {
					return err
				}
				existing.Occurrences++
				existing.LastSeenAt = now
				existing.UpdatedAt = now
				if risk.DecisionRank(hit.Decision) > risk.DecisionRank(existing.Decision) {
					existing.Decision = hit.Decision
					existing.ReasonCode = hit.ReasonCode
					existing.InternalReason = hit.InternalReason
				}
				if risk.SeverityRank(hit.Severity) > risk.SeverityRank(existing.Severity) {
					existing.Severity = hit.Severity
				}
				if _, err := tx.NewUpdate().Model(&existing).
					Column("occurrences", "last_seen_at", "decision", "severity", "reason_code", "internal_reason", "updated_at").
					WherePK().Exec(ctx); err != nil {
					return err
				}
				recorded = append(recorded, RecordedRiskEvent{Event: &existing, Created: false})
				merged = true
			}
			if merged {
				continue
			}
			if !created {
				return errors.New("risk event dedupe conflict could not be resolved")
			}
			if _, err := tx.NewInsert().Model(&model.RiskSignal{
				ID: uuid.NewString(), EventID: ev.ID, LicenseID: rec.LicenseID,
				ProductID: rec.ProductID, ActivationID: rec.ActivationID,
				DeviceSeatID: rec.DeviceSeatID, DeviceRef: rec.DeviceRef,
				IPAddress: rec.IPAddress, SignalType: hit.RuleKey,
				Category: hit.Category, Severity: hit.Severity, ScoreDelta: hit.ScoreDelta,
				Context: cloneRiskContext(hit.Context), DedupeKey: dedupeKey,
				OccurredAt: now, CreatedAt: now,
			}).Exec(ctx); err != nil {
				return err
			}
			recorded = append(recorded, RecordedRiskEvent{Event: &ev, Created: true})
			if ev.IPAddress != "" {
				state := risk.ScoreState(ev.ScoreDelta)
				if _, err := tx.NewRaw(`UPDATE risk_ip_profiles
					SET risk_score = GREATEST(risk_score, ?),
					    risk_state = CASE WHEN ? >= risk_score THEN ? ELSE risk_state END,
					    updated_at = now()
					WHERE ip_address = ?`, ev.ScoreDelta, ev.ScoreDelta, state, ev.IPAddress).Exec(ctx); err != nil {
					return err
				}
			}
			if ev.ProductID != "" && ev.DeviceRef != "" {
				state := risk.ScoreState(ev.ScoreDelta)
				if _, err := tx.NewRaw(`UPDATE risk_device_profiles
					SET risk_score = GREATEST(risk_score, ?),
					    risk_state = CASE WHEN ? >= risk_score THEN ? ELSE risk_state END,
					    updated_at = now()
					WHERE product_id = ? AND device_ref = ?`,
					ev.ScoreDelta, ev.ScoreDelta, state, ev.ProductID, ev.DeviceRef).Exec(ctx); err != nil {
					return err
				}
			}
		}
		if rec.RecordDecision {
			keys := rec.MatchedRuleKeys
			if keys == nil {
				keys = []string{}
			}
			if _, err := tx.NewInsert().Model(&model.RiskDecision{
				ID: uuid.NewString(), TraceID: rec.TraceID, LicenseID: rec.LicenseID,
				ProductID: rec.ProductID, Operation: rec.Operation, Decision: rec.Decision,
				ReasonCode: rec.ReasonCode, MatchedRuleKeys: keys,
				ScoreBefore: rec.ScoreBefore, ScoreAfter: rec.ScoreAfter,
				IPAddress: rec.IPAddress, DeviceRef: rec.DeviceRef,
				DurationMS: rec.DurationMS, CreatedAt: now,
			}).Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rec.LicenseID != "" {
		if _, err := s.RecomputeLicenseRiskState(ctx, rec.LicenseID, rec.HalfLife); err != nil {
			return recorded, err
		}
	}
	return recorded, nil
}

func cloneRiskContext(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// RecordRiskDecision stores one decision trace (used for sampled allow
// decisions and restriction refusals that do not create an event).
func (s *Store) RecordRiskDecision(ctx context.Context, d *model.RiskDecision) error {
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if d.MatchedRuleKeys == nil {
		d.MatchedRuleKeys = []string{}
	}
	_, err := s.DB.NewInsert().Model(d).Exec(ctx)
	return err
}

// ─── Events ───

type RiskEventFilter struct {
	Status    string
	Severity  string
	Decision  string
	RuleKey   string
	LicenseID string
	IPAddress string
	ProductID string
	DeviceRef string
	From      *time.Time
	To        *time.Time
	Sort      Sort
	Offset    int
	Limit     int
}

func (s *Store) ListRiskEvents(ctx context.Context, f RiskEventFilter) ([]*model.RiskEvent, int, error) {
	q := s.DB.NewSelect().Model((*model.RiskEvent)(nil))
	if f.Status != "" && f.Status != "all" {
		q = q.Where("risk_event.status = ?", f.Status)
	}
	if f.Severity != "" {
		q = q.Where("risk_event.severity = ?", f.Severity)
	}
	if f.Decision != "" {
		q = q.Where("risk_event.decision = ?", f.Decision)
	}
	if f.RuleKey != "" {
		q = q.Where("risk_event.rule_key = ?", f.RuleKey)
	}
	if f.LicenseID != "" {
		q = q.Where("risk_event.license_id = ?", f.LicenseID)
	}
	if f.IPAddress != "" {
		if ip, ok := ippolicy.Normalize(f.IPAddress); ok {
			q = q.Where("risk_event.ip_address = ?", ip)
		} else {
			q = q.Where("risk_event.ip_address = ?", f.IPAddress)
		}
	}
	if f.ProductID != "" {
		q = q.Where("risk_event.product_id = ?", f.ProductID)
	}
	if f.DeviceRef != "" {
		q = q.Where("risk_event.device_ref = ?", f.DeviceRef)
	}
	if f.From != nil {
		q = q.Where("risk_event.last_seen_at >= ?", *f.From)
	}
	if f.To != nil {
		q = q.Where("risk_event.last_seen_at < ?", *f.To)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	if f.Sort.Expr == "" {
		f.Sort = Sort{Expr: "risk_event.last_seen_at", Desc: true}
	}
	q = applySort(q, f.Sort, "risk_event.id")
	var out []*model.RiskEvent
	err = q.Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	return ensureSlice(out), total, err
}

func (s *Store) FindRiskEvent(ctx context.Context, id string) (*model.RiskEvent, error) {
	var ev model.RiskEvent
	err := s.DB.NewSelect().Model(&ev).Where("id = ?", id).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskEventNotFound
	}
	return &ev, err
}

// TransitionRiskEvent moves an open/acknowledged event to acknowledged,
// resolved or dismissed and recomputes the derived license state.
func (s *Store) TransitionRiskEvent(ctx context.Context, id, action, actor, note string) (*model.RiskEvent, error) {
	var ev model.RiskEvent
	now := time.Now().UTC()
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := tx.NewSelect().Model(&ev).Where("id = ?", id).For("UPDATE").Scan(ctx); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRiskEventNotFound
			}
			return err
		}
		switch action {
		case "ack":
			if ev.Status != "open" && ev.Status != "acknowledged" {
				return ErrRiskEventState
			}
			ev.Status = "acknowledged"
			if ev.AcknowledgedAt == nil {
				ev.AcknowledgedBy, ev.AcknowledgedAt = actor, &now
			}
		case "resolve", "dismiss":
			if ev.Status == "resolved" || ev.Status == "dismissed" {
				return ErrRiskEventState
			}
			ev.Status = "resolved"
			if action == "dismiss" {
				ev.Status = "dismissed"
			}
			ev.ResolvedBy, ev.ResolvedAt, ev.ResolutionNote = actor, &now, note
		default:
			return ErrRiskEventState
		}
		ev.UpdatedAt = now
		_, err := tx.NewUpdate().Model(&ev).
			Column("status", "acknowledged_by", "acknowledged_at", "resolved_by", "resolved_at", "resolution_note", "updated_at").
			WherePK().Exec(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	if ev.LicenseID != "" {
		if _, err := s.RecomputeLicenseRiskState(ctx, ev.LicenseID, 24*time.Hour); err != nil {
			return &ev, err
		}
	}
	return &ev, nil
}

// ─── Cases ───

type RiskCaseFilter struct {
	Status      string
	Severity    string
	SubjectType string
	SubjectID   string
	ProductID   string
	Sort        Sort
	Offset      int
	Limit       int
}

func (s *Store) ListRiskCases(ctx context.Context, f RiskCaseFilter) ([]*model.RiskCase, int, error) {
	q := s.DB.NewSelect().Model((*model.RiskCase)(nil))
	if f.Status != "" && f.Status != "all" {
		q = q.Where("risk_case.status = ?", f.Status)
	}
	if f.Severity != "" {
		q = q.Where("risk_case.severity = ?", f.Severity)
	}
	if f.SubjectType != "" {
		q = q.Where("risk_case.subject_type = ?", f.SubjectType)
	}
	if f.SubjectID != "" {
		q = q.Where("risk_case.subject_id = ?", f.SubjectID)
	}
	if f.ProductID != "" {
		q = q.Where("risk_case.product_id = ?", f.ProductID)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	if f.Sort.Expr == "" {
		f.Sort = Sort{Expr: "risk_case.updated_at", Desc: true}
	}
	q = applySort(q, f.Sort, "risk_case.id")
	var out []*model.RiskCase
	err = q.Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	if err != nil || len(out) == 0 {
		return out, total, err
	}
	ids := make([]string, len(out))
	for i, c := range out {
		ids[i] = c.ID
	}
	var counts []struct {
		CaseID string `bun:"case_id"`
		N      int    `bun:"n"`
	}
	if err := s.DB.NewRaw(`SELECT case_id, COUNT(*) AS n FROM risk_case_events
		WHERE case_id IN (?) GROUP BY case_id`, bun.List(ids)).Scan(ctx, &counts); err != nil {
		return out, total, err
	}
	byID := make(map[string]int, len(counts))
	for _, c := range counts {
		byID[c.CaseID] = c.N
	}
	for _, c := range out {
		c.EventCount = byID[c.ID]
	}
	return out, total, nil
}

func (s *Store) CreateRiskCase(ctx context.Context, c *model.RiskCase, eventIDs []string) error {
	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	if c.Status == "" {
		c.Status = "open"
	}
	if c.OpenedAt.IsZero() {
		c.OpenedAt = now
	}
	c.UpdatedAt = now
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if len(eventIDs) > 0 {
			var count int
			if err := tx.NewRaw(`SELECT COUNT(*) FROM risk_events WHERE id IN (?)`, bun.List(eventIDs)).Scan(ctx, &count); err != nil {
				return err
			}
			if count != len(uniqueStrings(eventIDs)) {
				return ErrRiskEventNotFound
			}
		}
		if _, err := tx.NewInsert().Model(c).Exec(ctx); err != nil {
			return err
		}
		for _, eventID := range uniqueStrings(eventIDs) {
			if _, err := tx.NewInsert().Model(&model.RiskCaseEvent{CaseID: c.ID, EventID: eventID, LinkedAt: now}).
				On("CONFLICT DO NOTHING").Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) FindRiskCase(ctx context.Context, id string) (*model.RiskCase, error) {
	var c model.RiskCase
	err := s.DB.NewSelect().Model(&c).Where("id = ?", id).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskCaseNotFound
	}
	return &c, err
}

func (s *Store) ListRiskCaseEvents(ctx context.Context, caseID string) ([]*model.RiskEvent, error) {
	sub := s.DB.NewSelect().Model((*model.RiskCaseEvent)(nil)).
		Column("event_id").Where("case_id = ?", caseID)
	var out []*model.RiskEvent
	err := s.DB.NewSelect().Model(&out).
		Where("risk_event.id IN (?)", sub).
		OrderExpr("risk_event.last_seen_at DESC").Scan(ctx)
	return out, err
}

func (s *Store) ListRiskCaseNotes(ctx context.Context, caseID string) ([]*model.RiskCaseNote, error) {
	var out []*model.RiskCaseNote
	err := s.DB.NewSelect().Model(&out).Where("case_id = ?", caseID).
		OrderExpr("created_at ASC, id ASC").Scan(ctx)
	return out, err
}

type RiskCaseUpdate struct {
	Title          *string
	Severity       *string
	Status         *string
	AssigneeUserID *string
	Summary        *string
	Resolution     *string
}

func (s *Store) UpdateRiskCase(ctx context.Context, id string, in RiskCaseUpdate) (*model.RiskCase, error) {
	var c model.RiskCase
	now := time.Now().UTC()
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := tx.NewSelect().Model(&c).Where("id = ?", id).For("UPDATE").Scan(ctx); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRiskCaseNotFound
			}
			return err
		}
		if in.Title != nil {
			c.Title = *in.Title
		}
		if in.Severity != nil {
			c.Severity = *in.Severity
		}
		if in.AssigneeUserID != nil {
			c.AssigneeUserID = *in.AssigneeUserID
		}
		if in.Summary != nil {
			c.Summary = *in.Summary
		}
		if in.Resolution != nil {
			c.Resolution = *in.Resolution
		}
		if in.Status != nil {
			c.Status = *in.Status
			if c.Status == "closed" {
				if c.ClosedAt == nil {
					c.ClosedAt = &now
				}
			} else {
				c.ClosedAt = nil
			}
		}
		c.UpdatedAt = now
		_, err := tx.NewUpdate().Model(&c).
			Column("title", "severity", "status", "assignee_user_id", "summary", "resolution", "updated_at", "closed_at").
			WherePK().Exec(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	if c.SubjectType == risk.SubjectLicense {
		_, _ = s.RecomputeLicenseRiskState(ctx, c.SubjectID, 24*time.Hour)
	}
	return &c, nil
}

func (s *Store) AddRiskCaseNote(ctx context.Context, n *model.RiskCaseNote) error {
	if n.ID == "" {
		n.ID = uuid.NewString()
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewInsert().Model(n).Exec(ctx); err != nil {
			return err
		}
		_, err := tx.NewUpdate().Model((*model.RiskCase)(nil)).
			Set("updated_at = now()").Where("id = ?", n.CaseID).Exec(ctx)
		return err
	})
}

// ─── Signals ───

type RiskSignalFilter struct {
	LicenseID  string
	ProductID  string
	IPAddress  string
	DeviceRef  string
	SignalType string
	Since      *time.Time
	Offset     int
	Limit      int
}

func (s *Store) RecordRiskSignal(ctx context.Context, sig *model.RiskSignal) error {
	if sig.ID == "" {
		sig.ID = uuid.NewString()
	}
	if sig.IPAddress != "" {
		sig.IPAddress, _ = ippolicy.Normalize(sig.IPAddress)
	}
	now := time.Now().UTC()
	if sig.OccurredAt.IsZero() {
		sig.OccurredAt = now
	}
	if sig.CreatedAt.IsZero() {
		sig.CreatedAt = now
	}
	if sig.Context == nil {
		sig.Context = map[string]any{}
	}
	if _, err := s.DB.NewInsert().Model(sig).Exec(ctx); err != nil {
		return err
	}
	if sig.LicenseID != "" {
		_, err := s.RecomputeLicenseRiskState(ctx, sig.LicenseID, 24*time.Hour)
		return err
	}
	return nil
}

func (s *Store) ListRiskSignals(ctx context.Context, f RiskSignalFilter) ([]*model.RiskSignal, int, error) {
	q := s.DB.NewSelect().Model((*model.RiskSignal)(nil))
	if f.LicenseID != "" {
		q = q.Where("license_id = ?", f.LicenseID)
	}
	if f.ProductID != "" {
		q = q.Where("product_id = ?", f.ProductID)
	}
	if f.IPAddress != "" {
		if ip, ok := ippolicy.Normalize(f.IPAddress); ok {
			q = q.Where("ip_address = ?", ip)
		}
	}
	if f.DeviceRef != "" {
		q = q.Where("device_ref = ?", f.DeviceRef)
	}
	if f.SignalType != "" {
		q = q.Where("signal_type = ?", f.SignalType)
	}
	if f.Since != nil {
		q = q.Where("occurred_at >= ?", *f.Since)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.RiskSignal
	err = q.OrderExpr("occurred_at DESC, id DESC").Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	return out, total, err
}

// ─── Profiles ───

type RiskIPLicense struct {
	LicenseID    string    `json:"license_id"`
	Status       string    `json:"status"`
	ProductName  string    `json:"product_name,omitempty"`
	PlanName     string    `json:"plan_name,omitempty"`
	FirstSeenAt  time.Time `json:"first_seen_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	UseCount     int64     `json:"use_count"`
	BlockedCount int64     `json:"blocked_count"`
}

func (s *Store) GetRiskIPProfile(ctx context.Context, rawIP string) (*model.RiskIPProfile, error) {
	ip, ok := ippolicy.Normalize(rawIP)
	if !ok {
		return nil, sql.ErrNoRows
	}
	if err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := refreshRiskIPProfilesTx(ctx, tx, []string{ip}); err != nil {
			return err
		}
		_, err := tx.NewRaw(`INSERT INTO risk_ip_profiles(ip_address, first_seen_at, last_seen_at, updated_at)
			VALUES (?, now(), now(), now()) ON CONFLICT (ip_address) DO NOTHING`, ip).Exec(ctx)
		return err
	}); err != nil {
		return nil, err
	}
	var p model.RiskIPProfile
	if err := s.DB.NewSelect().Model(&p).Where("ip_address = ?", ip).Scan(ctx); err != nil {
		return nil, err
	}
	var recentScore int
	if err := s.DB.NewRaw(`SELECT COALESCE(MAX(score_delta), 0) FROM risk_events
		WHERE ip_address = ? AND status IN ('open','acknowledged') AND last_seen_at >= now() - interval '7 days'`, ip).Scan(ctx, &recentScore); err == nil {
		if recentScore > p.RiskScore {
			p.RiskScore = recentScore
			p.RiskState = risk.ScoreState(recentScore)
		}
	}
	return &p, nil
}

// GetRiskIPProfileForProduct returns the same IP view without exposing
// aggregate counts from other products. A product-bound API key uses
// this path, while interactive admins can use the global profile.
func (s *Store) GetRiskIPProfileForProduct(ctx context.Context, rawIP, productID string) (*model.RiskIPProfile, error) {
	ip, ok := ippolicy.Normalize(rawIP)
	if !ok {
		return nil, sql.ErrNoRows
	}
	if productID == "" {
		return s.GetRiskIPProfile(ctx, ip)
	}
	var p model.RiskIPProfile
	err := s.DB.NewRaw(`SELECT s.ip_address,
		MIN(s.first_seen_at) AS first_seen_at,
		MAX(s.last_seen_at) AS last_seen_at,
		COUNT(DISTINCT s.license_id)::int AS license_count,
		COALESCE((SELECT COUNT(DISTINCT di.device_ref)::int FROM risk_device_ips di
			WHERE di.ip_address = s.ip_address AND di.product_id = ?), 0) AS device_count,
		COALESCE(SUM(s.use_count), 0)::bigint AS request_count,
		COALESCE(SUM(s.blocked_count), 0)::bigint AS blocked_count,
		COALESCE((SELECT MAX(e.score_delta)::int FROM risk_events e
			WHERE e.ip_address = s.ip_address AND e.product_id = ?
			  AND e.status IN ('open','acknowledged')
			  AND e.last_seen_at >= now() - interval '7 days'), 0) AS risk_score
		FROM license_ip_summary s
		JOIN licenses l ON l.id = s.license_id
		WHERE s.ip_address = ? AND l.product_id = ?
		GROUP BY s.ip_address`, productID, productID, ip, productID).Scan(ctx, &p)
	if errors.Is(err, sql.ErrNoRows) {
		// The IP may be present only in product device records (for
		// example after a blocked request with no accepted summary row).
		var fallback struct {
			FirstSeenAt time.Time `bun:"first_seen_at"`
			LastSeenAt  time.Time `bun:"last_seen_at"`
			DeviceCount int       `bun:"device_count"`
		}
		ferr := s.DB.NewRaw(`SELECT MIN(first_seen_at) AS first_seen_at,
			MAX(last_seen_at) AS last_seen_at,
			COUNT(DISTINCT device_ref)::int AS device_count
			FROM risk_device_ips WHERE product_id = ? AND ip_address = ?
			HAVING COUNT(*) > 0`, productID, ip).Scan(ctx, &fallback)
		if ferr != nil {
			return nil, ferr
		}
		p = model.RiskIPProfile{IPAddress: ip, FirstSeenAt: fallback.FirstSeenAt, LastSeenAt: fallback.LastSeenAt,
			DeviceCount: fallback.DeviceCount}
		err = nil
	}
	if err != nil {
		return nil, err
	}
	// Network classification is deployment-wide and contains no
	// cross-product usage counts. Copy only that metadata.
	var meta model.RiskIPProfile
	if merr := s.DB.NewSelect().Model(&meta).Where("ip_address = ?", ip).Scan(ctx); merr == nil {
		p.ASN, p.Organization, p.CountryCode, p.Region = meta.ASN, meta.Organization, meta.CountryCode, meta.Region
		p.IsHosting, p.IsProxy, p.IsVPN, p.IsTor = meta.IsHosting, meta.IsProxy, meta.IsVPN, meta.IsTor
		p.IsSharedNetwork, p.IsTrustedEgress = meta.IsSharedNetwork, meta.IsTrustedEgress
		p.ClassificationSource, p.EnrichedAt, p.EnrichmentExpiresAt = meta.ClassificationSource, meta.EnrichedAt, meta.EnrichmentExpiresAt
		p.Note = meta.Note
	}
	p.RiskState = risk.ScoreState(p.RiskScore)
	return &p, nil
}

func (s *Store) ListRiskIPLicenses(ctx context.Context, rawIP, productID string) ([]RiskIPLicense, error) {
	ip, ok := ippolicy.Normalize(rawIP)
	if !ok {
		return []RiskIPLicense{}, nil
	}
	query := `SELECT l.id AS license_id, l.status, COALESCE(pr.name, '') AS product_name,
		COALESCE(pl.name, '') AS plan_name, s.first_seen_at, s.last_seen_at,
		s.use_count, s.blocked_count
		FROM license_ip_summary s
		JOIN licenses l ON l.id = s.license_id
		LEFT JOIN products pr ON pr.id = l.product_id
		LEFT JOIN plans pl ON pl.id = l.plan_id
		WHERE s.ip_address = ?`
	args := []any{ip}
	if productID != "" {
		query += " AND l.product_id = ?"
		args = append(args, productID)
	}
	query += " ORDER BY s.last_seen_at DESC LIMIT 200"
	var out []RiskIPLicense
	err := s.DB.NewRaw(query, args...).Scan(ctx, &out)
	return out, err
}

type RiskDeviceLicense struct {
	LicenseID   string    `json:"license_id"`
	Status      string    `json:"status"`
	ProductName string    `json:"product_name,omitempty"`
	PlanName    string    `json:"plan_name,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

func (s *Store) GetRiskDeviceProfile(ctx context.Context, productID, ref string) (*model.RiskDeviceProfile, error) {
	now := time.Now().UTC()
	if _, err := s.DB.NewRaw(`INSERT INTO risk_device_profiles
		(product_id, device_ref, first_seen_at, last_seen_at, risk_score, risk_state, metadata, updated_at)
		VALUES (?, ?, ?, ?, 0, 'normal', '{}'::jsonb, ?)
		ON CONFLICT (product_id, device_ref) DO NOTHING`,
		productID, ref, now, now, now).Exec(ctx); err != nil {
		return nil, err
	}
	var p model.RiskDeviceProfile
	if err := s.DB.NewSelect().Model(&p).
		Where("product_id = ? AND device_ref = ?", productID, ref).Scan(ctx); err != nil {
		return nil, err
	}
	var count int
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_device_licenses WHERE product_id = ? AND device_ref = ?`, productID, ref).Scan(ctx, &count); err == nil {
		p.LicenseCount = count
	}
	var recentScore int
	if err := s.DB.NewRaw(`SELECT COALESCE(MAX(score_delta), 0) FROM risk_events
		WHERE product_id = ? AND device_ref = ? AND status IN ('open','acknowledged')
		  AND last_seen_at >= now() - interval '7 days'`, productID, ref).Scan(ctx, &recentScore); err == nil {
		if recentScore > p.RiskScore {
			p.RiskScore = recentScore
			p.RiskState = risk.ScoreState(recentScore)
		}
	}
	return &p, nil
}

func (s *Store) ListRiskDeviceLicenses(ctx context.Context, productID, ref string) ([]RiskDeviceLicense, error) {
	var out []RiskDeviceLicense
	err := s.DB.NewRaw(`SELECT l.id AS license_id, l.status, COALESCE(pr.name, '') AS product_name,
		COALESCE(pl.name, '') AS plan_name, dl.first_seen_at, dl.last_seen_at
		FROM risk_device_licenses dl
		JOIN licenses l ON l.id = dl.license_id
		LEFT JOIN products pr ON pr.id = l.product_id
		LEFT JOIN plans pl ON pl.id = l.plan_id
		WHERE dl.product_id = ? AND dl.device_ref = ?
		ORDER BY dl.last_seen_at DESC LIMIT 200`, productID, ref).Scan(ctx, &out)
	return out, err
}

func (s *Store) ListRiskDeviceIPs(ctx context.Context, productID, ref string) ([]model.RiskIPProfile, error) {
	var addresses []string
	if err := s.DB.NewRaw(`SELECT ip_address FROM risk_device_ips
		WHERE product_id = ? AND device_ref = ?
		GROUP BY ip_address ORDER BY MAX(last_seen_at) DESC, ip_address ASC LIMIT 100`,
		productID, ref).Scan(ctx, &addresses); err != nil {
		return nil, err
	}
	ips := make([]model.RiskIPProfile, 0, len(addresses))
	for _, ip := range addresses {
		p, err := s.GetRiskIPProfileForProduct(ctx, ip, productID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ips = append(ips, *p)
	}
	return ips, nil
}

// ─── Overview ───

type RiskTrendPoint struct {
	Date  time.Time `json:"date"`
	Total int64     `json:"total"`
	High  int64     `json:"high"`
}

type RiskTopLicense struct {
	LicenseID   string     `json:"license_id"`
	Status      string     `json:"status"`
	ProductName string     `json:"product_name,omitempty"`
	PlanName    string     `json:"plan_name,omitempty"`
	RiskScore   int        `json:"risk_score"`
	RiskState   string     `json:"risk_state"`
	OpenEvents  int        `json:"open_events"`
	LastRiskAt  *time.Time `json:"last_risk_at,omitempty"`
}

type RiskTopRule struct {
	RuleKey string `json:"rule_key"`
	Count   int64  `json:"count"`
}

type RiskOverview struct {
	HighRiskLicenses   int64                  `json:"high_risk_licenses"`
	OpenEvents         int64                  `json:"open_events"`
	OpenCases          int64                  `json:"open_cases"`
	ActiveRestrictions int64                  `json:"active_restrictions"`
	Blocked24h         int64                  `json:"blocked_24h"`
	Throttled24h       int64                  `json:"throttled_24h"`
	Trend              []RiskTrendPoint       `json:"trend"`
	TopLicenses        []RiskTopLicense       `json:"top_licenses"`
	TopIPs             []*model.RiskIPProfile `json:"top_ips"`
	TopRules           []RiskTopRule          `json:"top_rules"`
	RecentEvents       []*model.RiskEvent     `json:"recent_events"`
	EscalationSummary  RiskEscalationSummary  `json:"escalation_summary"`
}

func (s *Store) RiskOverview(ctx context.Context, productID string) (*RiskOverview, error) {
	out := &RiskOverview{
		Trend: []RiskTrendPoint{}, TopLicenses: []RiskTopLicense{},
		TopIPs: []*model.RiskIPProfile{}, TopRules: []RiskTopRule{},
		RecentEvents: []*model.RiskEvent{},
	}
	licenseFilter := ""
	productArgs := []any{}
	if productID != "" {
		licenseFilter = " AND l.product_id = ?"
		productArgs = append(productArgs, productID)
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM license_risk_state rs JOIN licenses l ON l.id = rs.license_id
		WHERE rs.risk_state IN ('review','restricted')`+licenseFilter, productArgs...).Scan(ctx, &out.HighRiskLicenses); err != nil {
		return nil, err
	}
	eventFilter, eventArgs := "", []any{}
	if productID != "" {
		eventFilter, eventArgs = " AND product_id = ?", []any{productID}
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_events WHERE status IN ('open','acknowledged')`+eventFilter, eventArgs...).Scan(ctx, &out.OpenEvents); err != nil {
		return nil, err
	}
	caseFilter, caseArgs := "", []any{}
	if productID != "" {
		caseFilter, caseArgs = " AND product_id = ?", []any{productID}
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_cases WHERE status <> 'closed'`+caseFilter, caseArgs...).Scan(ctx, &out.OpenCases); err != nil {
		return nil, err
	}
	// Lazily expire before counting.
	_, _ = s.ExpireRiskRestrictions(ctx)
	restrictionFilter, restrictionArgs := "", []any{}
	if productID != "" {
		restrictionFilter = ` AND (
			(subject_type = 'license' AND EXISTS (SELECT 1 FROM licenses l WHERE l.id = subject_id AND l.product_id = ?))
			OR (subject_type = 'device' AND split_part(subject_id, ':', 1) = ?)
			OR (subject_type = 'activation' AND EXISTS (
				SELECT 1 FROM activations a JOIN licenses l ON l.id = a.license_id
				WHERE a.id = subject_id AND l.product_id = ?
			))
		)`
		restrictionArgs = []any{productID, productID, productID}
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_restrictions
		WHERE status = 'active' AND starts_at <= now() AND expires_at > now()`+restrictionFilter, restrictionArgs...).Scan(ctx, &out.ActiveRestrictions); err != nil {
		return nil, err
	}
	decisionFilter, decisionArgs := "", []any{}
	if productID != "" {
		decisionFilter, decisionArgs = " AND product_id = ?", []any{productID}
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_decisions
		WHERE decision IN ('block','restrict') AND created_at >= now() - interval '24 hours'`+decisionFilter, decisionArgs...).Scan(ctx, &out.Blocked24h); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT COUNT(*) FROM risk_decisions
		WHERE decision = 'throttle' AND created_at >= now() - interval '24 hours'`+decisionFilter, decisionArgs...).Scan(ctx, &out.Throttled24h); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT date_trunc('day', last_seen_at) AS date, COUNT(*) AS total,
		COUNT(*) FILTER (WHERE severity IN ('high','critical')) AS high
		FROM risk_events WHERE last_seen_at >= now() - interval '7 days'`+eventFilter+`
		GROUP BY date_trunc('day', last_seen_at) ORDER BY date ASC`, eventArgs...).Scan(ctx, &out.Trend); err != nil {
		return nil, err
	}
	if err := s.DB.NewRaw(`SELECT l.id AS license_id, l.status, COALESCE(pr.name, '') AS product_name,
		COALESCE(pl.name, '') AS plan_name, rs.risk_score, rs.risk_state, rs.open_events, rs.last_risk_at
		FROM license_risk_state rs JOIN licenses l ON l.id = rs.license_id
		LEFT JOIN products pr ON pr.id = l.product_id LEFT JOIN plans pl ON pl.id = l.plan_id
		WHERE rs.risk_score > 0`+licenseFilter+`
		ORDER BY rs.risk_score DESC, rs.open_events DESC, l.id ASC LIMIT 10`, productArgs...).Scan(ctx, &out.TopLicenses); err != nil {
		return nil, err
	}
	if productID == "" {
		if err := s.DB.NewRaw(`SELECT * FROM risk_ip_profiles
			ORDER BY blocked_count DESC, request_count DESC, license_count DESC, ip_address ASC LIMIT 10`).Scan(ctx, &out.TopIPs); err != nil {
			return nil, err
		}
	} else {
		var addresses []string
		if err := s.DB.NewRaw(`SELECT s.ip_address FROM license_ip_summary s
			JOIN licenses l ON l.id = s.license_id WHERE l.product_id = ?
			GROUP BY s.ip_address
			ORDER BY SUM(s.blocked_count) DESC, SUM(s.use_count) DESC,
			         COUNT(DISTINCT s.license_id) DESC, s.ip_address ASC LIMIT 10`, productID).Scan(ctx, &addresses); err != nil {
			return nil, err
		}
		for _, ip := range addresses {
			p, err := s.GetRiskIPProfileForProduct(ctx, ip, productID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out.TopIPs = append(out.TopIPs, p)
		}
	}
	if err := s.DB.NewRaw(`SELECT rule_key, COUNT(*) AS count FROM risk_events WHERE true`+eventFilter+`
		GROUP BY rule_key ORDER BY count DESC, rule_key ASC LIMIT 10`, eventArgs...).Scan(ctx, &out.TopRules); err != nil {
		return nil, err
	}
	summary, err := s.RiskEscalationSummary(ctx, productID)
	if err != nil {
		return nil, err
	}
	out.EscalationSummary = *summary
	events, _, err := s.ListRiskEvents(ctx, RiskEventFilter{ProductID: productID, Limit: 10})
	if err != nil {
		return nil, err
	}
	out.Trend = ensureSlice(out.Trend)
	out.TopLicenses = ensureSlice(out.TopLicenses)
	out.TopIPs = ensureSlice(out.TopIPs)
	out.TopRules = ensureSlice(out.TopRules)
	out.RecentEvents = ensureSlice(events)
	return out, nil
}

// ListLicenseRiskState returns a derived state; a missing row reads as
// normal/0 without requiring a write.
func (s *Store) ListLicenseRiskState(ctx context.Context, licenseID string) (*model.LicenseRiskState, error) {
	var st model.LicenseRiskState
	err := s.DB.NewSelect().Model(&st).Where("license_id = ?", licenseID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return &model.LicenseRiskState{LicenseID: licenseID, RiskState: risk.StateNormal, ScoreUpdatedAt: time.Now().UTC()}, nil
	}
	return &st, err
}

// Timeline combines risk events and signals for one license, newest
// first. The handler adds restrictions and decisions around it.
func (s *Store) ListLicenseRiskTimeline(ctx context.Context, licenseID string, limit int) ([]*model.RiskEvent, error) {
	var out []*model.RiskEvent
	err := s.DB.NewSelect().Model(&out).
		Where("license_id = ?", licenseID).
		OrderExpr("last_seen_at DESC, id DESC").Limit(limit).Scan(ctx)
	return out, err
}

func ensureSlice[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// DeviceSeatExistsForIdentifier reports whether a device already holds a
// seat on this license. It lets the risk layer distinguish a new seat
// claim from repeat activation without guessing.
func (s *Store) DeviceSeatExistsForIdentifier(ctx context.Context, licenseID, identifier string) (bool, error) {
	var exists bool
	err := s.DB.NewRaw(`SELECT EXISTS(SELECT 1 FROM device_seats
		WHERE license_id = ? AND device_identifier = ?)`, licenseID, identifier).Scan(ctx, &exists)
	return exists, err
}
