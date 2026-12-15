package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
)

var (
	// ErrIPAllowlistEmpty refuses a transition that would leave an enabled
	// whitelist with no entries. An enabled empty list would lock the whole
	// license out by accident.
	ErrIPAllowlistEmpty = errors.New("IP allowlist is empty")
	// ErrIPAllowlistNotFound means the entry is not on this license.
	ErrIPAllowlistNotFound = errors.New("IP allowlist entry not found")
	// ErrIPAllowlistInvalidCIDR means the supplied address/network cannot
	// be represented as an IPv4 or IPv6 CIDR.
	ErrIPAllowlistInvalidCIDR = errors.New("invalid IP allowlist CIDR")
	// ErrIPAllowlistExists means the normalized CIDR is already on this
	// license's allowlist.
	ErrIPAllowlistExists = errors.New("IP allowlist entry already exists")
)

// LicenseIPPolicy is the complete admin view of a license's IP policy:
// the two switches, the allowlist, and the current legacy-data hints.
type LicenseIPPolicy struct {
	IPWhitelistEnabled        bool                        `json:"ip_whitelist_enabled"`
	DeviceSeatIPLimitEnabled  bool                        `json:"device_seat_ip_limit_enabled"`
	Allowlist                 []*model.LicenseIPAllowlist `json:"allowlist"`
	DeviceSeatIPConflicts     int                         `json:"device_seat_ip_conflicts"`
	DeviceSeatsMissingClaimIP int                         `json:"device_seats_missing_claim_ip"`
}

// LicenseIPPolicyChange is returned by a policy update so the handler
// can audit both sides without a second read.
type LicenseIPPolicyChange struct {
	Before *model.License
	After  *model.License
}

// LicenseIPUsageInput describes one observed license use. RecordEvent
// should be true for activations, deactivations, floating checkouts and
// policy blocks; lower-volume calls can rely on the first-seen rule so
// the summary stays exact without writing an event on every poll.
type LicenseIPUsageInput struct {
	LicenseID    string
	ActivationID string
	DeviceSeatID string
	DeviceRef    string
	Action       string
	Outcome      string
	ReasonCode   string
	IPAddress    string
	PeerIP       string
	RecordEvent  bool
}

// LicenseIPEventFilter narrows an event query. Zero values mean no filter.
type LicenseIPEventFilter struct {
	IPAddress string
	Action    string
	Outcome   string
	From      *time.Time
	To        *time.Time
}

// GetLicenseIPPolicy returns the admin policy view for one license. The
// caller is responsible for checking product scope first.
func (s *Store) GetLicenseIPPolicy(ctx context.Context, licenseID string) (*LicenseIPPolicy, error) {
	var lic struct {
		IPWhitelistEnabled       bool `bun:"ip_whitelist_enabled"`
		DeviceSeatIPLimitEnabled bool `bun:"device_seat_ip_limit_enabled"`
	}
	err := s.DB.NewSelect().Model((*model.License)(nil)).
		Column("ip_whitelist_enabled", "device_seat_ip_limit_enabled").
		Where("id = ?", licenseID).
		Scan(ctx, &lic)
	if err != nil {
		return nil, err
	}

	allowlist := make([]*model.LicenseIPAllowlist, 0)
	if err := s.DB.NewSelect().Model(&allowlist).
		Where("license_id = ?", licenseID).
		OrderExpr("created_at ASC, id ASC").
		Scan(ctx); err != nil {
		return nil, err
	}

	var conflicts int
	if err := s.DB.NewRaw(`
		SELECT COUNT(*)
		  FROM (
			SELECT claim_ip
			  FROM device_seats
			 WHERE license_id = ?
			   AND revoked_at IS NULL
			   AND claim_ip <> ''
			 GROUP BY claim_ip
			HAVING COUNT(*) > 1
		  ) conflicting`, licenseID).Scan(ctx, &conflicts); err != nil {
		return nil, err
	}

	var missing int
	if err := s.DB.NewRaw(`
		SELECT COUNT(*)
		  FROM device_seats
		 WHERE license_id = ?
		   AND revoked_at IS NULL
		   AND claim_ip = ''`, licenseID).Scan(ctx, &missing); err != nil {
		return nil, err
	}

	return &LicenseIPPolicy{
		IPWhitelistEnabled:        lic.IPWhitelistEnabled,
		DeviceSeatIPLimitEnabled:  lic.DeviceSeatIPLimitEnabled,
		Allowlist:                 allowlist,
		DeviceSeatIPConflicts:     conflicts,
		DeviceSeatsMissingClaimIP: missing,
	}, nil
}

// UpdateLicenseIPPolicy changes either or both switches under the
// license row lock. Enabling the whitelist without at least one entry
// is refused instead of writing a policy that denies everything.
func (s *Store) UpdateLicenseIPPolicy(ctx context.Context, licenseID string, whitelistEnabled, seatLimitEnabled *bool) (*LicenseIPPolicyChange, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var before model.License
	err = tx.NewSelect().Model(&before).
		Column("id", "ip_whitelist_enabled", "device_seat_ip_limit_enabled").
		Where("id = ?", licenseID).
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}

	after := before
	if whitelistEnabled != nil {
		after.IPWhitelistEnabled = *whitelistEnabled
	}
	if seatLimitEnabled != nil {
		after.DeviceSeatIPLimitEnabled = *seatLimitEnabled
	}
	if after.IPWhitelistEnabled {
		count, err := tx.NewSelect().Model((*model.LicenseIPAllowlist)(nil)).
			Where("license_id = ?", licenseID).Count(ctx)
		if err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, ErrIPAllowlistEmpty
		}
	}

	if _, err := tx.NewUpdate().Model((*model.License)(nil)).
		Set("ip_whitelist_enabled = ?", after.IPWhitelistEnabled).
		Set("device_seat_ip_limit_enabled = ?", after.DeviceSeatIPLimitEnabled).
		Set("updated_at = now()").
		Where("id = ?", licenseID).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &LicenseIPPolicyChange{Before: &before, After: &after}, nil
}

// AddLicenseIPAllowlist inserts a normalized CIDR under the license
// row lock. The lock serializes duplicates and concurrent enable/delete
// operations on the same license's whitelist.
func (s *Store) AddLicenseIPAllowlist(ctx context.Context, licenseID, cidr, note, createdBy string) (*model.LicenseIPAllowlist, error) {
	normalized, err := ippolicy.NormalizePrefix(cidr)
	if err != nil {
		return nil, errors.Join(ErrIPAllowlistInvalidCIDR, err)
	}
	cidr = normalized
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var locked string
	if err := tx.NewRaw("SELECT id FROM licenses WHERE id = ? FOR UPDATE", licenseID).Scan(ctx, &locked); err != nil {
		return nil, err
	}
	var exists bool
	if err := tx.NewRaw(`
		SELECT EXISTS (
			SELECT 1 FROM license_ip_allowlist
			 WHERE license_id = ? AND cidr = ?
		)`, licenseID, cidr).Scan(ctx, &exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrIPAllowlistExists
	}
	entry := &model.LicenseIPAllowlist{
		ID:        newID(),
		LicenseID: licenseID,
		CIDR:      cidr,
		Note:      note,
		CreatedBy: createdBy,
	}
	if _, err := tx.NewInsert().Model(entry).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return entry, nil
}

// DeleteLicenseIPAllowlist removes an entry unless that would leave an
// enabled whitelist empty. The license lock serialises it with the
// switch update and concurrent allowlist writes.
func (s *Store) DeleteLicenseIPAllowlist(ctx context.Context, licenseID, entryID string) (*model.LicenseIPAllowlist, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var lic struct {
		IPWhitelistEnabled bool `bun:"ip_whitelist_enabled"`
	}
	err = tx.NewSelect().Model((*model.License)(nil)).
		Column("ip_whitelist_enabled").
		Where("id = ?", licenseID).
		For("UPDATE").
		Scan(ctx, &lic)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}

	entry := new(model.LicenseIPAllowlist)
	err = tx.NewSelect().Model(entry).
		Where("id = ? AND license_id = ?", entryID, licenseID).
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIPAllowlistNotFound
	}
	if err != nil {
		return nil, err
	}

	if lic.IPWhitelistEnabled {
		count, err := tx.NewSelect().Model((*model.LicenseIPAllowlist)(nil)).
			Where("license_id = ?", licenseID).Count(ctx)
		if err != nil {
			return nil, err
		}
		if count <= 1 {
			return nil, ErrIPAllowlistEmpty
		}
	}
	if _, err := tx.NewDelete().Model((*model.LicenseIPAllowlist)(nil)).
		Where("id = ? AND license_id = ?", entryID, licenseID).Exec(ctx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return entry, nil
}

// LicenseIPAllowed reports whether the address matches at least one
// allowlist prefix for the license. An empty allowlist is always false;
// an invalid address is treated as not allowed.
func (s *Store) LicenseIPAllowed(ctx context.Context, licenseID, ip string) (bool, error) {
	if _, ok := ippolicy.Normalize(ip); !ok {
		return false, nil
	}
	var entries []string
	if err := s.DB.NewRaw(`
		SELECT cidr FROM license_ip_allowlist WHERE license_id = ?`, licenseID).Scan(ctx, &entries); err != nil {
		return false, err
	}
	for _, cidr := range entries {
		if ippolicy.Contains(cidr, ip) {
			return true, nil
		}
	}
	return false, nil
}

// RecordLicenseIPUsage updates the per-license/IP aggregate and, when
// needed, appends a detail event. It skips an unusable address: callers
// enforcing a policy reject such requests before reaching this method.
func (s *Store) RecordLicenseIPUsage(ctx context.Context, in LicenseIPUsageInput) error {
	ip, ok := ippolicy.Normalize(in.IPAddress)
	if !ok {
		return nil
	}
	peer, _ := ippolicy.Normalize(in.PeerIP)
	if in.Outcome == "" {
		in.Outcome = model.IPOutcomeAllowed
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Detail events are sampled on a 24-hour bucket per license/IP. The
	// bucket is measured from the newest detail row, not from the aggregate
	// row: the aggregate is refreshed by every request, so using it here
	// would suppress periodic samples for a continuously polling client. A
	// new address and an explicit policy/lifecycle event always write a row.
	var eventDue bool
	if err := tx.NewRaw(`
		SELECT COALESCE((
			SELECT created_at <= now() - interval '24 hours'
			  FROM license_ip_events
			 WHERE license_id = ? AND ip_address = ?
			 ORDER BY created_at DESC
			 LIMIT 1
		), true)`, in.LicenseID, ip).Scan(ctx, &eventDue); err != nil {
		return err
	}

	if _, err := tx.NewRaw(`
		INSERT INTO license_ip_summary
			(license_id, ip_address, first_seen_at, last_seen_at,
			 use_count, blocked_count, last_action, last_outcome)
		VALUES (?, ?, now(), now(), 1,
			CASE WHEN ? = 'blocked' THEN 1 ELSE 0 END, ?, ?)
		ON CONFLICT (license_id, ip_address) DO UPDATE SET
			last_seen_at = now(),
			use_count = license_ip_summary.use_count + 1,
			blocked_count = license_ip_summary.blocked_count +
				CASE WHEN EXCLUDED.last_outcome = 'blocked' THEN 1 ELSE 0 END,
			last_action = EXCLUDED.last_action,
			last_outcome = EXCLUDED.last_outcome`,
		in.LicenseID, ip, in.Outcome, in.Action, in.Outcome).Exec(ctx); err != nil {
		return err
	}

	if in.RecordEvent || eventDue {
		event := &model.LicenseIPEvent{
			ID:           newID(),
			LicenseID:    in.LicenseID,
			ActivationID: in.ActivationID,
			DeviceSeatID: in.DeviceSeatID,
			DeviceRef:    in.DeviceRef,
			Action:       in.Action,
			Outcome:      in.Outcome,
			ReasonCode:   in.ReasonCode,
			IPAddress:    ip,
			PeerIP:       peer,
		}
		if _, err := tx.NewInsert().Model(event).Exec(ctx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListLicenseIPActivity returns per-IP aggregates newest first.
func (s *Store) ListLicenseIPActivity(ctx context.Context, licenseID, ip string, offset, limit int) ([]*model.LicenseIPSummary, int, error) {
	q := s.DB.NewSelect().Model((*model.LicenseIPSummary)(nil)).
		Where("license_id = ?", licenseID).
		OrderExpr("last_seen_at DESC, ip_address ASC")
	if normalized, ok := ippolicy.Normalize(ip); ok {
		q = q.Where("ip_address = ?", normalized)
	} else if ip != "" {
		q = q.Where("ip_address = ?", ip)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.LicenseIPSummary
	err = q.Offset(offset).Limit(limit).Scan(ctx, &out)
	return out, total, err
}

// PruneLicenseIPEvents deletes sampled detail rows older than before.
// Aggregate rows are intentionally kept for the lifetime of the license.
func (s *Store) PruneLicenseIPEvents(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.DB.NewDelete().Model((*model.LicenseIPEvent)(nil)).
		Where("created_at < ?", before).Exec(ctx)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListLicenseIPEvents returns detail events newest first with the
// filters supported by the admin IP activity page.
func (s *Store) ListLicenseIPEvents(ctx context.Context, licenseID string, f LicenseIPEventFilter, offset, limit int) ([]*model.LicenseIPEvent, int, error) {
	q := s.DB.NewSelect().Model((*model.LicenseIPEvent)(nil)).
		Where("license_id = ?", licenseID).
		OrderExpr("created_at DESC, id DESC")
	if f.IPAddress != "" {
		if normalized, ok := ippolicy.Normalize(f.IPAddress); ok {
			q = q.Where("ip_address = ?", normalized)
		} else {
			q = q.Where("ip_address = ?", f.IPAddress)
		}
	}
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.Outcome != "" {
		q = q.Where("outcome = ?", f.Outcome)
	}
	if f.From != nil {
		q = q.Where("created_at >= ?", *f.From)
	}
	if f.To != nil {
		q = q.Where("created_at < ?", *f.To)
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []*model.LicenseIPEvent
	err = q.Offset(offset).Limit(limit).Scan(ctx, &out)
	return out, total, err
}

// UpdateLicenseIPForActivation records the most recent successful use
// on an activation. It preserves the first-activation IPAddress and
// only changes last_ip/last_seen_at.
func (s *Store) updateActivationIPIn(ctx context.Context, db bun.IDB, activationID, ip string) error {
	ip, ok := ippolicy.Normalize(ip)
	if !ok {
		return nil
	}
	_, err := db.NewRaw(`
		UPDATE activations
		   SET last_ip = ?, last_seen_at = now(), last_verified = now()
		 WHERE id = ?`, ip, activationID).Exec(ctx)
	return err
}
