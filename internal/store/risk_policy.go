package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

var (
	ErrRiskPolicyNotFound      = errors.New("risk policy not found")
	ErrRiskLabelExists         = errors.New("risk IP label already exists")
	ErrRiskLabelNotFound       = errors.New("risk IP label not found")
	ErrRiskRestrictionExists   = errors.New("an active risk restriction already exists")
	ErrRiskRestrictionNotFound = errors.New("risk restriction not found")
	ErrRiskRestrictionInactive = errors.New("risk restriction is not active")
)

// ─── Policies ───

// ListRiskPolicies lists policies, filtered to one product's visible
// scope when productID is non-empty (system policies plus policies
// owned by that product, its plans, or its licenses).
func (s *Store) ListRiskPolicies(ctx context.Context, productID string) ([]*model.RiskPolicy, error) {
	return s.ListRiskPoliciesSorted(ctx, productID, Sort{})
}

// ListRiskPoliciesSorted is ListRiskPolicies with a handler-validated
// ordering. A zero Sort keeps the stable newest-first default.
func (s *Store) ListRiskPoliciesSorted(ctx context.Context, productID string, sort Sort) ([]*model.RiskPolicy, error) {
	q := s.DB.NewSelect().Model((*model.RiskPolicy)(nil))
	if productID != "" {
		q = q.Where(`(risk_policy.scope_type = 'system'
			OR (risk_policy.scope_type = 'product' AND risk_policy.scope_id = ?)
			OR (risk_policy.scope_type = 'plan' AND EXISTS (
				SELECT 1 FROM plans p WHERE p.id = risk_policy.scope_id AND p.product_id = ?
			))
			OR (risk_policy.scope_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = risk_policy.scope_id AND l.product_id = ?
			)))`, productID, productID, productID)
	}
	if sort.Expr == "" {
		sort = Sort{Expr: "risk_policy.updated_at", Desc: true}
	}
	q = applySort(q, sort, "risk_policy.id")
	var out []*model.RiskPolicy
	if err := q.Scan(ctx, &out); err != nil {
		return nil, err
	}
	if err := s.attachRiskPolicyVersions(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) FindRiskPolicy(ctx context.Context, id string) (*model.RiskPolicy, error) {
	p := new(model.RiskPolicy)
	if err := s.DB.NewSelect().Model(p).
		Where("risk_policy.id = ?", id).Scan(ctx); err != nil {
		return nil, err
	}
	if err := s.attachRiskPolicyVersions(ctx, []*model.RiskPolicy{p}); err != nil {
		return nil, err
	}
	return p, nil
}

// attachRiskPolicyVersions loads immutable rule bodies separately instead
// of relying on Bun relation aliases. This keeps table-qualified filters
// unambiguous in list, detail, cache and simulator queries.
func (s *Store) attachRiskPolicyVersions(ctx context.Context, policies []*model.RiskPolicy) error {
	ids := make([]string, 0, len(policies))
	for _, p := range policies {
		p.ActiveVersion = nil
		if p.ActiveVersionID != "" {
			ids = append(ids, p.ActiveVersionID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	var versions []*model.RiskPolicyVersion
	if err := s.DB.NewSelect().Model(&versions).
		Where("id IN (?)", bun.In(ids)).Scan(ctx); err != nil {
		return err
	}
	byID := make(map[string]*model.RiskPolicyVersion, len(versions))
	for _, v := range versions {
		byID[v.ID] = v
	}
	for _, p := range policies {
		p.ActiveVersion = byID[p.ActiveVersionID]
	}
	return nil
}

// RiskPolicyProductID resolves the product a policy scope belongs to.
// System scope returns an empty product ID (visible to every product).
func (s *Store) RiskPolicyProductID(ctx context.Context, scopeType, scopeID string) (string, error) {
	switch scopeType {
	case risk.ScopeSystem:
		return "", nil
	case risk.ScopeProduct:
		var id string
		err := s.DB.NewRaw("SELECT id FROM products WHERE id = ?", scopeID).Scan(ctx, &id)
		return id, err
	case risk.ScopePlan:
		var id string
		err := s.DB.NewRaw("SELECT product_id FROM plans WHERE id = ?", scopeID).Scan(ctx, &id)
		return id, err
	case risk.ScopeLicense:
		return s.GetLicenseProductID(ctx, scopeID)
	default:
		return "", sql.ErrNoRows
	}
}

// CreateRiskPolicy inserts the policy and its first immutable version.
func (s *Store) CreateRiskPolicy(ctx context.Context, p *model.RiskPolicy, v *model.RiskPolicyVersion) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if v.ID == "" {
		v.ID = uuid.NewString()
	}
	v.PolicyID = p.ID
	v.Version = 1
	if v.SchemaVersion == 0 {
		v.SchemaVersion = 1
	}
	checksum, err := risk.Checksum(v.Mode, v.Rules)
	if err != nil {
		return err
	}
	v.Checksum = checksum
	p.ActiveVersionID = v.ID
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if v.CreatedAt.IsZero() {
		v.CreatedAt = now
	}
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewInsert().Model(p).Exec(ctx); err != nil {
			return err
		}
		if _, err := tx.NewInsert().Model(v).Exec(ctx); err != nil {
			return err
		}
		return nil
	})
}

// UpdateRiskPolicy updates identity/scope/enabled metadata and, when v
// is non-nil, appends a new immutable version and activates it.
func (s *Store) UpdateRiskPolicy(ctx context.Context, p *model.RiskPolicy, v *model.RiskPolicyVersion) error {
	now := time.Now().UTC()
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		var current model.RiskPolicy
		if err := tx.NewSelect().Model(&current).Where("id = ?", p.ID).For("UPDATE").Scan(ctx); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRiskPolicyNotFound
			}
			return err
		}
		p.CreatedAt = current.CreatedAt
		p.CreatedBy = current.CreatedBy
		p.UpdatedAt = now
		if _, err := tx.NewUpdate().Model(p).
			Column("name", "description", "scope_type", "scope_id", "enabled", "priority", "updated_at").
			WherePK().Exec(ctx); err != nil {
			return err
		}
		if v == nil {
			return nil
		}
		var latest int
		if err := tx.NewRaw("SELECT COALESCE(MAX(version), 0) FROM risk_policy_versions WHERE policy_id = ?", p.ID).Scan(ctx, &latest); err != nil {
			return err
		}
		if v.ID == "" {
			v.ID = uuid.NewString()
		}
		v.PolicyID = p.ID
		v.Version = latest + 1
		if v.SchemaVersion == 0 {
			v.SchemaVersion = 1
		}
		checksum, err := risk.Checksum(v.Mode, v.Rules)
		if err != nil {
			return err
		}
		v.Checksum = checksum
		if v.CreatedAt.IsZero() {
			v.CreatedAt = now
		}
		if _, err := tx.NewInsert().Model(v).Exec(ctx); err != nil {
			return err
		}
		p.ActiveVersionID = v.ID
		_, err = tx.NewUpdate().Model((*model.RiskPolicy)(nil)).
			Set("active_version_id = ?", v.ID).
			Set("updated_at = ?", now).
			Where("id = ?", p.ID).Exec(ctx)
		return err
	})
}

// DisableRiskPolicy soft-deletes a policy: history and event links stay
// intact, while it stops participating in evaluation.
func (s *Store) DisableRiskPolicy(ctx context.Context, id string) error {
	res, err := s.DB.NewUpdate().Model((*model.RiskPolicy)(nil)).
		Set("enabled = false").Set("updated_at = ?", time.Now().UTC()).
		Where("id = ?", id).Exec(ctx)
	if err != nil {
		return err
	}
	return deletedOne(res, nil)
}

func (s *Store) ListRiskPolicyVersions(ctx context.Context, policyID string) ([]*model.RiskPolicyVersion, error) {
	var out []*model.RiskPolicyVersion
	err := s.DB.NewSelect().Model(&out).
		Where("policy_id = ?", policyID).
		OrderExpr("version DESC").Scan(ctx)
	return out, err
}

// ActiveRiskPolicyBindings loads every enabled policy with its active
// version for the in-process compiled rule cache.
func (s *Store) ActiveRiskPolicyBindings(ctx context.Context) ([]risk.PolicyBinding, error) {
	var policies []*model.RiskPolicy
	if err := s.DB.NewSelect().Model(&policies).
		Where("enabled = true").
		Where("active_version_id IS NOT NULL").
		OrderExpr("priority ASC, updated_at ASC, id ASC").
		Scan(ctx); err != nil {
		return nil, err
	}
	if err := s.attachRiskPolicyVersions(ctx, policies); err != nil {
		return nil, err
	}
	out := make([]risk.PolicyBinding, 0, len(policies))
	for _, p := range policies {
		if p.ActiveVersion == nil {
			continue
		}
		out = append(out, risk.PolicyBinding{
			PolicyID: p.ID, PolicyVersionID: p.ActiveVersion.ID,
			PolicyName: p.Name, ScopeType: p.ScopeType, ScopeID: p.ScopeID,
			Priority: p.Priority, Mode: p.ActiveVersion.Mode,
			Rules: p.ActiveVersion.Rules, UpdatedAt: p.UpdatedAt,
		})
	}
	return out, nil
}

// ─── Network labels ───

func (s *Store) ListRiskIPLabels(ctx context.Context, productID string) ([]*model.RiskIPLabel, error) {
	q := s.DB.NewSelect().Model((*model.RiskIPLabel)(nil)).
		OrderExpr("risk_ip_label.scope_type ASC, risk_ip_label.label ASC, risk_ip_label.cidr ASC")
	if productID != "" {
		q = q.Where(`(risk_ip_label.scope_type = 'system'
			OR (risk_ip_label.scope_type = 'product' AND risk_ip_label.scope_id = ?)
			OR (risk_ip_label.scope_type = 'plan' AND EXISTS (
				SELECT 1 FROM plans p WHERE p.id = risk_ip_label.scope_id AND p.product_id = ?
			))
			OR (risk_ip_label.scope_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = risk_ip_label.scope_id AND l.product_id = ?
			)))`, productID, productID, productID)
	}
	var out []*model.RiskIPLabel
	err := q.Scan(ctx, &out)
	return out, err
}

func (s *Store) ListActiveRiskIPLabels(ctx context.Context) ([]*model.RiskIPLabel, error) {
	var out []*model.RiskIPLabel
	err := s.DB.NewSelect().Model(&out).
		Where("expires_at IS NULL OR expires_at > now()").
		OrderExpr("scope_type ASC, id ASC").Scan(ctx)
	return out, err
}

func (s *Store) FindRiskIPLabel(ctx context.Context, id string) (*model.RiskIPLabel, error) {
	var l model.RiskIPLabel
	err := s.DB.NewSelect().Model(&l).Where("id = ?", id).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskLabelNotFound
	}
	return &l, err
}

func (s *Store) CreateRiskIPLabel(ctx context.Context, l *model.RiskIPLabel) error {
	if l.ID == "" {
		l.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if l.CreatedAt.IsZero() {
		l.CreatedAt = now
	}
	l.UpdatedAt = now
	if _, err := s.DB.NewInsert().Model(l).Exec(ctx); err != nil {
		if isUniqueViolation(err) {
			return ErrRiskLabelExists
		}
		return err
	}
	return nil
}

func (s *Store) UpdateRiskIPLabel(ctx context.Context, l *model.RiskIPLabel) error {
	l.UpdatedAt = time.Now().UTC()
	res, err := s.DB.NewUpdate().Model(l).
		Column("label", "cidr", "note", "expires_at", "updated_at").
		WherePK().Exec(ctx)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrRiskLabelExists
		}
		return err
	}
	return deletedOne(res, nil)
}

func (s *Store) DeleteRiskIPLabel(ctx context.Context, id string) error {
	res, err := s.DB.NewDelete().Model((*model.RiskIPLabel)(nil)).Where("id = ?", id).Exec(ctx)
	return deletedOne(res, err)
}

// ─── Restrictions ───

type RiskRestrictionFilter struct {
	SubjectType string
	SubjectID   string
	Status      string // active, expired, revoked, or empty for all
	ProductID   string
	Offset      int
	Limit       int
}

// ExpireRiskRestrictions lazily flips elapsed rows. Reads also check
// expires_at directly, so correctness never depends on this worker.
func (s *Store) ExpireRiskRestrictions(ctx context.Context) (int64, error) {
	res, err := s.DB.NewUpdate().Model((*model.RiskRestriction)(nil)).
		Set("status = 'expired'").Set("updated_at = now()").
		Where("status = 'active' AND expires_at <= now()").Exec(ctx)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) ListRiskRestrictions(ctx context.Context, f RiskRestrictionFilter) ([]*model.RiskRestriction, int, error) {
	if _, err := s.ExpireRiskRestrictions(ctx); err != nil {
		return nil, 0, err
	}
	q := s.DB.NewSelect().Model((*model.RiskRestriction)(nil))
	if f.SubjectType != "" {
		q = q.Where("risk_restriction.subject_type = ?", f.SubjectType)
	}
	if f.SubjectID != "" {
		q = q.Where("risk_restriction.subject_id = ?", f.SubjectID)
	}
	switch f.Status {
	case "":
	case "all":
	default:
		q = q.Where("risk_restriction.status = ?", f.Status)
	}
	if f.ProductID != "" {
		q = q.Where(`(
			(risk_restriction.subject_type = 'license' AND EXISTS (
				SELECT 1 FROM licenses l WHERE l.id = risk_restriction.subject_id AND l.product_id = ?
			))
			OR (risk_restriction.subject_type = 'device' AND split_part(risk_restriction.subject_id, ':', 1) = ?)
			OR (risk_restriction.subject_type = 'activation' AND EXISTS (
				SELECT 1 FROM activations a JOIN licenses l ON l.id = a.license_id
				WHERE a.id = risk_restriction.subject_id AND l.product_id = ?
			))
		)`, f.ProductID, f.ProductID, f.ProductID)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.RiskRestriction
	err = q.OrderExpr("risk_restriction.updated_at DESC, risk_restriction.id ASC").
		Offset(f.Offset).Limit(f.Limit).Scan(ctx, &out)
	return out, total, err
}

func (s *Store) CreateRiskRestriction(ctx context.Context, r *model.RiskRestriction) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.Source == "" {
		r.Source = "manual"
	}
	if r.Status == "" {
		r.Status = "active"
	}
	now := time.Now().UTC()
	if r.StartsAt.IsZero() {
		r.StartsAt = now
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewRaw(`UPDATE risk_restrictions SET status = 'expired', updated_at = now()
			WHERE status = 'active' AND expires_at <= now()`).Exec(ctx); err != nil {
			return err
		}
		if _, err := tx.NewRaw(`SELECT pg_advisory_xact_lock(hashtext(?))`,
			r.SubjectType+"|"+r.SubjectID+"|"+r.Action).Exec(ctx); err != nil {
			return err
		}
		var existing int
		if err := tx.NewRaw(`SELECT count(*) FROM risk_restrictions
			WHERE subject_type = ? AND subject_id = ? AND action = ? AND status = 'active'
			  AND starts_at <= now() AND expires_at > now()`,
			r.SubjectType, r.SubjectID, r.Action).Scan(ctx, &existing); err != nil {
			return err
		}
		if existing > 0 {
			return ErrRiskRestrictionExists
		}
		_, err := tx.NewInsert().Model(r).Exec(ctx)
		return err
	})
}

// EnsureRiskRestriction returns the active restriction for a subject and
// action when one exists, otherwise inserts r. The advisory lock makes
// concurrent rule evaluations converge on one durable hold.
func (s *Store) EnsureRiskRestriction(ctx context.Context, r *model.RiskRestriction) (*model.RiskRestriction, bool, error) {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.Source == "" {
		r.Source = "rule"
	}
	if r.Status == "" {
		r.Status = "active"
	}
	now := time.Now().UTC()
	if r.StartsAt.IsZero() {
		r.StartsAt = now
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	var existing model.RiskRestriction
	created := false
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.NewRaw(`UPDATE risk_restrictions SET status = 'expired', updated_at = now()
			WHERE status = 'active' AND expires_at <= now()`).Exec(ctx); err != nil {
			return err
		}
		if _, err := tx.NewRaw(`SELECT pg_advisory_xact_lock(hashtext(?))`,
			r.SubjectType+"|"+r.SubjectID+"|"+r.Action).Exec(ctx); err != nil {
			return err
		}
		err := tx.NewSelect().Model(&existing).
			Where("subject_type = ? AND subject_id = ? AND action = ? AND status = 'active' AND starts_at <= now() AND expires_at > now()",
				r.SubjectType, r.SubjectID, r.Action).
			OrderExpr("expires_at DESC, id ASC").Limit(1).Scan(ctx)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.NewInsert().Model(r).Exec(ctx); err != nil {
			return err
		}
		existing = *r
		created = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return &existing, created, nil
}

func (s *Store) FindRiskRestriction(ctx context.Context, id string) (*model.RiskRestriction, error) {
	var r model.RiskRestriction
	err := s.DB.NewSelect().Model(&r).Where("id = ?", id).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskRestrictionNotFound
	}
	return &r, err
}

// RevokeRiskRestriction revokes a currently active restriction.
func (s *Store) RevokeRiskRestriction(ctx context.Context, id, actor, reason string) (*model.RiskRestriction, error) {
	var out model.RiskRestriction
	err := s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if err := tx.NewSelect().Model(&out).Where("id = ?", id).For("UPDATE").Scan(ctx); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRiskRestrictionNotFound
			}
			return err
		}
		if out.Status != "active" {
			return ErrRiskRestrictionInactive
		}
		now := time.Now().UTC()
		_, err := tx.NewUpdate().Model((*model.RiskRestriction)(nil)).
			Set("status = 'revoked'").Set("revoked_by = ?", actor).
			Set("revoked_at = ?", now).Set("revoked_reason = ?", reason).
			Set("updated_at = ?", now).Where("id = ?", id).Exec(ctx)
		if err != nil {
			return err
		}
		out.Status, out.RevokedBy, out.RevokedAt, out.RevokedReason = "revoked", actor, &now, reason
		out.UpdatedAt = now
		return nil
	})
	return &out, err
}

// ActiveRiskRestrictionsFor returns restrictions that apply to any of
// the supplied subjects right now. Empty subjects are skipped.
func (s *Store) ActiveRiskRestrictionsFor(ctx context.Context, licenseID, ipAddress, deviceSubjectID, activationID string, now time.Time) ([]*model.RiskRestriction, error) {
	subjects := []struct {
		kind string
		id   string
	}{
		{risk.SubjectLicense, licenseID},
		{risk.SubjectIP, ipAddress},
		{risk.SubjectDevice, deviceSubjectID},
		{risk.SubjectActivation, activationID},
	}
	q := s.DB.NewSelect().Model((*model.RiskRestriction)(nil)).
		Where("status = 'active' AND starts_at <= ? AND expires_at > ?", now, now)
	clauses := make([]string, 0, 4)
	args := make([]any, 0, 8)
	for _, sub := range subjects {
		if sub.id == "" {
			continue
		}
		clauses = append(clauses, "(subject_type = ? AND subject_id = ?)")
		args = append(args, sub.kind, sub.id)
	}
	if len(clauses) == 0 {
		return []*model.RiskRestriction{}, nil
	}
	q = q.Where("("+joinWithOr(clauses)+")", args...)
	var out []*model.RiskRestriction
	err := q.OrderExpr("expires_at ASC, id ASC").Scan(ctx, &out)
	return out, err
}

func joinWithOr(clauses []string) string {
	out := ""
	for i, c := range clauses {
		if i > 0 {
			out += " OR "
		}
		out += c
	}
	return out
}
