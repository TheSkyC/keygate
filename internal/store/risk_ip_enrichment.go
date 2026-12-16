package store

import (
	"context"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

// RiskIPEnrichment is normalized local metadata for one stored IP profile.
// It is written only by the background risk worker; request evaluation
// reads the profile row and never performs an MMDB lookup inline.
type RiskIPEnrichment struct {
	IPAddress            string
	ASN                  string
	Organization         string
	CountryCode          string
	Region               string
	IsHosting            bool
	IsProxy              bool
	IsVPN                bool
	IsTor                bool
	ClassificationSource string
	EnrichedAt           time.Time
	EnrichmentExpiresAt  time.Time
}

// ListRiskIPsNeedingEnrichment returns stored profiles with missing or
// expired metadata. A non-empty ips slice limits the work to the batch
// that just produced observations.
func (s *Store) ListRiskIPsNeedingEnrichment(ctx context.Context, ips []string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 1000 {
		limit = 1000
	}
	q := s.DB.NewSelect().Model((*model.RiskIPProfile)(nil)).
		Column("ip_address").
		Where("(enriched_at IS NULL OR enrichment_expires_at IS NULL OR enrichment_expires_at <= now())")
	if len(ips) > 0 {
		q = q.Where("ip_address IN (?)", bun.List(ips))
	}
	var out []string
	err := q.OrderExpr(`CASE WHEN enriched_at IS NULL THEN 0 ELSE 1 END,
		last_seen_at DESC, ip_address ASC`).Limit(limit).Scan(ctx, &out)
	return out, err
}

// ApplyRiskIPEnrichments updates profile metadata without changing usage
// counts, network labels or risk state. Unknown addresses are persisted
// with their source and expiry too, so the worker does not retry them on
// every observation flush.
func (s *Store) ApplyRiskIPEnrichments(ctx context.Context, rows []RiskIPEnrichment) error {
	if len(rows) == 0 {
		return nil
	}
	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		for _, row := range rows {
			if _, err := tx.NewRaw(`UPDATE risk_ip_profiles SET
				asn = ?, organization = ?, country_code = ?, region = ?,
				is_hosting = ?, is_proxy = ?, is_vpn = ?, is_tor = ?,
				classification_source = ?, enriched_at = ?, enrichment_expires_at = ?,
				updated_at = now()
				WHERE ip_address = ?`,
				row.ASN, row.Organization, row.CountryCode, row.Region,
				row.IsHosting, row.IsProxy, row.IsVPN, row.IsTor,
				row.ClassificationSource, row.EnrichedAt, row.EnrichmentExpiresAt,
				row.IPAddress).Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
}
