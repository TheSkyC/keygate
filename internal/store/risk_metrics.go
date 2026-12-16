package store

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
)

// RiskObservation is a compact, privacy-preserving observation emitted
// after a public SDK request. It contains no License Key or token.
type RiskObservation struct {
	LicenseID string
	ProductID string
	IPAddress string
	DeviceRef string
	Operation string
	Outcome   string // allowed | blocked | failed
	At        time.Time
}

type RiskMetricQuery struct {
	LicenseID      string
	ProductID      string
	PlanID         string
	IPAddress      string
	DeviceRef      string
	ClientVersion  string
	LicenseCreated time.Time
	DeviceSeatMode bool
	Windows        []string
	RuleKeys       []string
}

type metricBucketKey struct {
	bucket    time.Time
	scopeType string
	scopeID   string
	metric    string
}

type deviceLicenseKey struct {
	productID string
	deviceRef string
	licenseID string
}

type deviceIPKey struct {
	productID string
	deviceRef string
	ipAddress string
}

func deviceScopeID(productID, deviceRef string) string {
	if productID == "" || deviceRef == "" {
		return ""
	}
	return productID + ":" + deviceRef
}

// RecordRiskObservations flushes a batch of request observations into
// per-minute metric buckets and profile association tables. It is called
// by the risk service's background worker, never on the enforcement path.
func (s *Store) RecordRiskObservations(ctx context.Context, observations []RiskObservation) error {
	if len(observations) == 0 {
		return nil
	}
	buckets := make(map[metricBucketKey]int64)
	devLicenses := make(map[deviceLicenseKey]time.Time)
	devIPs := make(map[deviceIPKey]time.Time)
	type deviceBatch struct {
		productID string
		ref       string
		firstAt   time.Time
		lastAt    time.Time
		firstIP   string
		lastIP    string
		claims    int64
	}
	devices := make(map[string]*deviceBatch)
	ips := make(map[string]struct{})
	now := time.Now().UTC()

	addMetric := func(at time.Time, scopeType, scopeID, metric string, delta int64) {
		if scopeID == "" || metric == "" || delta == 0 {
			return
		}
		bucket := at.UTC().Truncate(time.Minute)
		buckets[metricBucketKey{bucket: bucket, scopeType: scopeType, scopeID: scopeID, metric: metric}] += delta
	}
	for _, obs := range observations {
		at := obs.At.UTC()
		if at.IsZero() {
			at = now
		}
		ip, _ := ippolicy.Normalize(obs.IPAddress)
		ref := strings.TrimSpace(obs.DeviceRef)
		op := strings.TrimSpace(obs.Operation)
		outcome := strings.TrimSpace(obs.Outcome)
		if ip != "" {
			ips[ip] = struct{}{}
		}
		scopes := make([]struct {
			kind string
			id   string
		}, 0, 3)
		if obs.LicenseID != "" {
			scopes = append(scopes, struct{ kind, id string }{risk.SubjectLicense, obs.LicenseID})
		}
		if ip != "" {
			scopes = append(scopes, struct{ kind, id string }{risk.SubjectIP, ip})
		}
		if id := deviceScopeID(obs.ProductID, ref); id != "" {
			scopes = append(scopes, struct{ kind, id string }{risk.SubjectDevice, id})
		}
		for _, sc := range scopes {
			addMetric(at, sc.kind, sc.id, "requests", 1)
			if op != "" {
				addMetric(at, sc.kind, sc.id, "op_"+op, 1)
			}
			switch op {
			case risk.OperationActivate:
				addMetric(at, sc.kind, sc.id, "activation_count", 1)
			case risk.OperationSeatClaim:
				addMetric(at, sc.kind, sc.id, "seat_claims", 1)
			case risk.OperationVerify:
				addMetric(at, sc.kind, sc.id, "verification_count", 1)
			case risk.OperationUsage:
				addMetric(at, sc.kind, sc.id, "usage_count", 1)
			case risk.OperationDownload, risk.OperationFeed:
				addMetric(at, sc.kind, sc.id, "download_count", 1)
			}
			switch outcome {
			case model.IPOutcomeFailed:
				addMetric(at, sc.kind, sc.id, "failed_requests", 1)
				if op != "" {
					addMetric(at, sc.kind, sc.id, "op_"+op+"_failed", 1)
				}
				if op == risk.OperationVerify || op == risk.OperationAuthFailure {
					addMetric(at, sc.kind, sc.id, "failed_verifications", 1)
				}
			case model.IPOutcomeBlocked:
				addMetric(at, sc.kind, sc.id, "blocked_requests", 1)
				if op != "" {
					addMetric(at, sc.kind, sc.id, "op_"+op+"_blocked", 1)
				}
				if op == risk.OperationVerify {
					addMetric(at, sc.kind, sc.id, "blocked_verifications", 1)
				}
				if op == risk.OperationActivate {
					addMetric(at, sc.kind, sc.id, "blocked_activations", 1)
				}
			}
		}
		if op == risk.OperationDeactivate && obs.LicenseID != "" && outcome == model.IPOutcomeAllowed {
			scopes = append(scopes, struct{ kind, id string }{risk.SubjectLicense, obs.LicenseID})
			addMetric(at, risk.SubjectLicense, obs.LicenseID, "seat_revocations", 1)
		}
		if obs.ProductID != "" && ref != "" && obs.LicenseID != "" {
			key := deviceLicenseKey{obs.ProductID, ref, obs.LicenseID}
			if prev, ok := devLicenses[key]; !ok || at.After(prev) {
				devLicenses[key] = at
			}
		}
		if obs.ProductID != "" && ref != "" && ip != "" {
			key := deviceIPKey{obs.ProductID, ref, ip}
			if prev, ok := devIPs[key]; !ok || at.After(prev) {
				devIPs[key] = at
			}
		}
		if obs.ProductID != "" && ref != "" {
			key := obs.ProductID + "\x00" + ref
			d := devices[key]
			if d == nil {
				d = &deviceBatch{productID: obs.ProductID, ref: ref}
				devices[key] = d
			}
			if d.firstAt.IsZero() || at.Before(d.firstAt) {
				d.firstAt, d.firstIP = at, ip
			}
			if d.lastAt.IsZero() || !at.Before(d.lastAt) {
				d.lastAt, d.lastIP = at, ip
			}
			if op == risk.OperationSeatClaim && outcome == model.IPOutcomeAllowed {
				d.claims++
			}
		}
	}

	return s.DB.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		for k, v := range buckets {
			if _, err := tx.NewRaw(`INSERT INTO risk_metric_buckets
				(bucket_start, scope_type, scope_id, metric, value, updated_at)
				VALUES (?, ?, ?, ?, ?, now())
				ON CONFLICT (bucket_start, scope_type, scope_id, metric)
				DO UPDATE SET value = risk_metric_buckets.value + EXCLUDED.value, updated_at = now()`,
				k.bucket, k.scopeType, k.scopeID, k.metric, v).Exec(ctx); err != nil {
				return err
			}
		}
		for k, at := range devLicenses {
			if _, err := tx.NewRaw(`INSERT INTO risk_device_licenses
				(product_id, device_ref, license_id, first_seen_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (product_id, device_ref, license_id)
				DO UPDATE SET first_seen_at = LEAST(risk_device_licenses.first_seen_at, EXCLUDED.first_seen_at),
				              last_seen_at = GREATEST(risk_device_licenses.last_seen_at, EXCLUDED.last_seen_at)`,
				k.productID, k.deviceRef, k.licenseID, at, at).Exec(ctx); err != nil {
				return err
			}
		}
		for k, at := range devIPs {
			if _, err := tx.NewRaw(`INSERT INTO risk_device_ips
				(product_id, device_ref, ip_address, first_seen_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (product_id, device_ref, ip_address)
				DO UPDATE SET first_seen_at = LEAST(risk_device_ips.first_seen_at, EXCLUDED.first_seen_at),
				              last_seen_at = GREATEST(risk_device_ips.last_seen_at, EXCLUDED.last_seen_at)`,
				k.productID, k.deviceRef, k.ipAddress, at, at).Exec(ctx); err != nil {
				return err
			}
		}
		for _, d := range devices {
			if d.lastAt.IsZero() {
				d.lastAt = now
			}
			if d.firstAt.IsZero() {
				d.firstAt = d.lastAt
			}
			if _, err := tx.NewRaw(`INSERT INTO risk_device_profiles
				(product_id, device_ref, first_seen_at, last_seen_at, first_ip, last_ip,
				 license_count, seat_count, risk_score, risk_state, metadata, updated_at)
				VALUES (?, ?, ?, ?, ?, ?,
				 (SELECT count(*) FROM risk_device_licenses WHERE product_id = ? AND device_ref = ?),
				 ?, 0, 'normal', '{}'::jsonb, now())
				ON CONFLICT (product_id, device_ref) DO UPDATE SET
				 first_seen_at = LEAST(risk_device_profiles.first_seen_at, EXCLUDED.first_seen_at),
				 last_seen_at = GREATEST(risk_device_profiles.last_seen_at, EXCLUDED.last_seen_at),
				 first_ip = CASE WHEN risk_device_profiles.first_ip = '' THEN EXCLUDED.first_ip ELSE risk_device_profiles.first_ip END,
				 last_ip = CASE WHEN EXCLUDED.last_ip <> '' AND risk_device_profiles.last_seen_at <= EXCLUDED.last_seen_at
				                THEN EXCLUDED.last_ip ELSE risk_device_profiles.last_ip END,
				 license_count = (SELECT count(*) FROM risk_device_licenses
				                  WHERE product_id = EXCLUDED.product_id AND device_ref = EXCLUDED.device_ref),
				 seat_count = risk_device_profiles.seat_count + EXCLUDED.seat_count,
				 updated_at = now()`,
				d.productID, d.ref, d.firstAt, d.lastAt, d.firstIP, d.lastIP,
				d.productID, d.ref, d.claims).Exec(ctx); err != nil {
				return err
			}
		}
		if len(ips) > 0 {
			if err := refreshRiskIPProfilesTx(ctx, tx, mapKeys(ips)); err != nil {
				return err
			}
		}
		return nil
	})
}

func refreshRiskIPProfilesTx(ctx context.Context, tx bun.Tx, ips []string) error {
	var labels []*model.RiskIPLabel
	if err := tx.NewSelect().Model(&labels).
		Where("expires_at IS NULL OR expires_at > now()").Scan(ctx); err != nil {
		return err
	}
	for _, raw := range ips {
		ip, ok := ippolicy.Normalize(raw)
		if !ok {
			continue
		}
		var agg struct {
			FirstSeen    *time.Time `bun:"first_seen"`
			LastSeen     *time.Time `bun:"last_seen"`
			LicenseCount int64      `bun:"license_count"`
			RequestCount int64      `bun:"request_count"`
			BlockedCount int64      `bun:"blocked_count"`
		}
		if err := tx.NewRaw(`SELECT MIN(first_seen_at) AS first_seen, MAX(last_seen_at) AS last_seen,
			COUNT(DISTINCT license_id) AS license_count, COALESCE(SUM(use_count), 0) AS request_count,
			COALESCE(SUM(blocked_count), 0) AS blocked_count
			FROM license_ip_summary WHERE ip_address = ?`, ip).Scan(ctx, &agg); err != nil {
			return err
		}
		if agg.FirstSeen == nil || agg.LastSeen == nil {
			continue
		}
		var deviceCount int64
		if err := tx.NewRaw(`SELECT COUNT(DISTINCT device_ref) FROM risk_device_ips WHERE ip_address = ?`, ip).Scan(ctx, &deviceCount); err != nil {
			return err
		}
		trusted, shared := false, false
		for _, l := range labels {
			// The profile is global; only system labels can safely
			// become profile-wide flags. Product/plan/license labels
			// are evaluated with their scope in RiskMetricsFor.
			if l.ScopeType != risk.ScopeSystem || !ippolicy.Contains(l.CIDR, ip) {
				continue
			}
			if l.Label == "trusted_egress" {
				trusted = true
			}
			if l.Label == "shared_nat" {
				shared = true
			}
		}
		if _, err := tx.NewRaw(`INSERT INTO risk_ip_profiles
			(ip_address, first_seen_at, last_seen_at, license_count, device_count,
			 request_count, blocked_count, is_shared_network, is_trusted_egress, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, now())
			ON CONFLICT (ip_address) DO UPDATE SET
			 first_seen_at = LEAST(risk_ip_profiles.first_seen_at, EXCLUDED.first_seen_at),
			 last_seen_at = GREATEST(risk_ip_profiles.last_seen_at, EXCLUDED.last_seen_at),
			 license_count = EXCLUDED.license_count,
			 device_count = EXCLUDED.device_count,
			 request_count = EXCLUDED.request_count,
			 blocked_count = EXCLUDED.blocked_count,
			 is_shared_network = EXCLUDED.is_shared_network,
			 is_trusted_egress = EXCLUDED.is_trusted_egress,
			 updated_at = now()`,
			ip, *agg.FirstSeen, *agg.LastSeen, agg.LicenseCount, deviceCount,
			agg.RequestCount, agg.BlockedCount, shared, trusted).Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

func mapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// RiskMetricsFor computes one normalized context for every window a
// policy references. Distinct-IP/device counts come from the existing
// aggregate tables; burst counters come from risk_metric_buckets.
func (s *Store) RiskMetricsFor(ctx context.Context, q RiskMetricQuery) (risk.MetricsByWindow, error) {
	windows := uniqueWindows(q.Windows)
	out := make(risk.MetricsByWindow, len(windows))
	now := time.Now().UTC()
	ageMinutes := 0
	if !q.LicenseCreated.IsZero() {
		ageMinutes = max(0, int(now.Sub(q.LicenseCreated).Minutes()))
	}
	for _, w := range windows {
		out[w] = map[string]any{
			"license_age_minutes":   ageMinutes,
			"is_trusted_egress":     false,
			"is_shared_network":     false,
			"transfers":             int64(0),
			"transfer_attempts":     int64(0),
			"transfer_denied_count": int64(0),
		}
	}
	if len(windows) == 0 {
		return out, nil
	}

	// Network classification: active labels and any cached IP profile flags.
	if ip, ok := ippolicy.Normalize(q.IPAddress); ok {
		var labels []*model.RiskIPLabel
		if err := s.DB.NewSelect().Model(&labels).Where("expires_at IS NULL OR expires_at > now()").Scan(ctx); err != nil {
			return nil, err
		}
		trusted, shared := false, false
		for _, l := range labels {
			if !riskLabelApplies(l, q.ProductID, q.PlanID, q.LicenseID) || !ippolicy.Contains(l.CIDR, ip) {
				continue
			}
			if l.Label == "trusted_egress" {
				trusted = true
			}
			if l.Label == "shared_nat" {
				shared = true
			}
		}
		var profile model.RiskIPProfile
		if err := s.DB.NewSelect().Model(&profile).Where("ip_address = ?", ip).Scan(ctx); err == nil {
			shared = shared || profile.IsSharedNetwork
			trusted = trusted || profile.IsTrustedEgress
			for _, w := range windows {
				out[w]["is_hosting"] = profile.IsHosting
				out[w]["is_proxy"] = profile.IsProxy
				out[w]["is_vpn"] = profile.IsVPN
				out[w]["is_tor"] = profile.IsTor
				// Local GeoIP metadata is optional. Omit empty strings so
				// a policy condition cannot treat missing data as a match.
				if profile.ASN != "" {
					out[w]["asn"] = profile.ASN
				}
				if profile.Organization != "" {
					out[w]["organization"] = profile.Organization
				}
				if profile.CountryCode != "" {
					out[w]["country_code"] = profile.CountryCode
				}
				if profile.Region != "" {
					out[w]["region"] = profile.Region
				}
			}
		}
		for _, w := range windows {
			out[w]["is_trusted_egress"] = trusted
			out[w]["is_shared_network"] = shared
		}
	}

	// Metric-bucket sums, once per scope, for all windows.
	addSums := func(scopeType, scopeID string) error {
		if scopeID == "" {
			return nil
		}
		sums, err := sumRiskMetricWindows(ctx, s.DB, scopeType, scopeID, windows, now)
		if err != nil {
			return err
		}
		for w, metrics := range sums {
			for metric, value := range metrics {
				switch metric {
				case "requests":
					out[w]["request_count"] = value
				case "activation_count":
					out[w]["activation_count"] = value
				case "seat_claims":
					out[w]["seat_claims"] = value
				case "seat_revocations":
					out[w]["seat_revocations"] = value
				case "failed_verifications":
					out[w]["failed_verifications"] = value
				default:
					out[w][metric] = value
				}
			}
		}
		return nil
	}
	if err := addSums(risk.SubjectLicense, q.LicenseID); err != nil {
		return nil, err
	}
	if ip, ok := ippolicy.Normalize(q.IPAddress); ok {
		if err := addSums(risk.SubjectIP, ip); err != nil {
			return nil, err
		}
	}
	if id := deviceScopeID(q.ProductID, q.DeviceRef); id != "" {
		if err := addSums(risk.SubjectDevice, id); err != nil {
			return nil, err
		}
	}

	// License IP summary -> distinct_ips / distinct_subnets / ip_changes.
	if q.LicenseID != "" {
		var rows []struct {
			IPAddress  string    `bun:"ip_address"`
			LastSeenAt time.Time `bun:"last_seen_at"`
		}
		if err := s.DB.NewRaw(`SELECT ip_address, last_seen_at FROM license_ip_summary WHERE license_id = ?`, q.LicenseID).Scan(ctx, &rows); err != nil {
			return nil, err
		}
		var geoByIP map[string]model.RiskIPProfile
		if hasAnyRule(q.RuleKeys, "license.geo_change") && len(rows) > 0 {
			addresses := make([]string, 0, len(rows))
			for _, r := range rows {
				addresses = append(addresses, r.IPAddress)
			}
			var profiles []model.RiskIPProfile
			if err := s.DB.NewSelect().Model(&profiles).
				Where("ip_address IN (?)", bun.List(addresses)).Scan(ctx); err != nil {
				return nil, err
			}
			geoByIP = make(map[string]model.RiskIPProfile, len(profiles))
			for _, p := range profiles {
				geoByIP[p.IPAddress] = p
			}
		}
		for _, w := range windows {
			since := now.Add(-windowDuration(w))
			ips := make(map[string]struct{})
			subnets := make(map[string]struct{})
			countries := make(map[string]struct{})
			regions := make(map[string]struct{})
			for _, r := range rows {
				if r.LastSeenAt.Before(since) {
					continue
				}
				ips[r.IPAddress] = struct{}{}
				subnets[subnetKey(r.IPAddress)] = struct{}{}
				if p, ok := geoByIP[r.IPAddress]; ok {
					if p.CountryCode != "" {
						countries[p.CountryCode] = struct{}{}
					}
					if p.Region != "" {
						regions[p.Region] = struct{}{}
					}
				}
			}
			out[w]["distinct_ips"] = len(ips)
			out[w]["distinct_subnets"] = len(subnets)
			out[w]["ip_changes"] = max(0, len(ips)-1)
			if hasAnyRule(q.RuleKeys, "license.geo_change") {
				out[w]["distinct_countries"] = len(countries)
				out[w]["distinct_regions"] = len(regions)
			}
		}
	}

	// Device-seat or activation counts for distinct/new devices.
	if q.LicenseID != "" {
		table := "activations"
		if q.DeviceSeatMode {
			table = "device_seats"
		}
		var rows []struct {
			CreatedAt  time.Time  `bun:"created_at"`
			LastSeenAt *time.Time `bun:"last_seen_at"`
		}
		if err := s.DB.NewRaw(fmt.Sprintf(`SELECT created_at, last_seen_at FROM %s WHERE license_id = ?`, table), q.LicenseID).Scan(ctx, &rows); err != nil {
			return nil, err
		}
		for _, w := range windows {
			since := now.Add(-windowDuration(w))
			distinct, added := 0, 0
			for _, r := range rows {
				if !r.CreatedAt.Before(since) {
					added++
				}
				if r.LastSeenAt != nil && !r.LastSeenAt.Before(since) {
					distinct++
				}
			}
			out[w]["distinct_devices"] = distinct
			out[w]["new_devices"] = added
			seatClaims, _ := out[w]["seat_claims"].(int64)
			seatRevs, _ := out[w]["seat_revocations"].(int64)
			out[w]["seat_changes"] = int64(seatClaims + seatRevs)
		}
	}

	// IP -> distinct licenses.
	if ip, ok := ippolicy.Normalize(q.IPAddress); ok {
		var rows []struct {
			LastSeenAt time.Time `bun:"last_seen_at"`
		}
		query := `SELECT s.last_seen_at FROM license_ip_summary s
			JOIN licenses l ON l.id = s.license_id WHERE s.ip_address = ?`
		args := []any{ip}
		if q.ProductID != "" {
			query += " AND l.product_id = ?"
			args = append(args, q.ProductID)
		}
		if err := s.DB.NewRaw(query, args...).Scan(ctx, &rows); err != nil {
			return nil, err
		}
		for _, w := range windows {
			since := now.Add(-windowDuration(w))
			count := 0
			for _, r := range rows {
				if !r.LastSeenAt.Before(since) {
					count++
				}
			}
			out[w]["distinct_licenses"] = count
		}
	}

	// Device -> distinct licenses and IPs.
	if q.ProductID != "" && q.DeviceRef != "" {
		var licRows []struct {
			LicenseID  string    `bun:"license_id"`
			LastSeenAt time.Time `bun:"last_seen_at"`
		}
		if err := s.DB.NewRaw(`SELECT license_id, last_seen_at FROM risk_device_licenses
			WHERE product_id = ? AND device_ref = ?`, q.ProductID, q.DeviceRef).Scan(ctx, &licRows); err != nil {
			return nil, err
		}
		var ipRows []struct {
			IPAddress  string    `bun:"ip_address"`
			LastSeenAt time.Time `bun:"last_seen_at"`
		}
		if err := s.DB.NewRaw(`SELECT ip_address, last_seen_at FROM risk_device_ips
			WHERE product_id = ? AND device_ref = ?`, q.ProductID, q.DeviceRef).Scan(ctx, &ipRows); err != nil {
			return nil, err
		}
		for _, w := range windows {
			since := now.Add(-windowDuration(w))
			licenses := make(map[string]struct{})
			for _, r := range licRows {
				if !r.LastSeenAt.Before(since) {
					licenses[r.LicenseID] = struct{}{}
				}
			}
			ips := make(map[string]struct{})
			for _, r := range ipRows {
				if !r.LastSeenAt.Before(since) {
					ips[r.IPAddress] = struct{}{}
				}
			}
			// License, IP and device scopes can all contribute to the
			// same normalized field. Keep the strongest count instead
			// of letting a not-yet-flushed device profile erase the
			// license/IP evidence loaded above.
			out[w]["distinct_licenses"] = max(metricInt(out[w]["distinct_licenses"]), len(licenses))
			out[w]["distinct_ips"] = max(metricInt(out[w]["distinct_ips"]), len(ips))
			out[w]["ip_changes"] = max(metricInt(out[w]["ip_changes"]), max(0, len(ips)-1))
		}
	}

	// Device-transfer policy journal feeds the transfer rules. Run only
	// when a caller actually references one of those rules so ordinary
	// verification traffic pays no extra queries.
	if q.RuleKeys != nil && hasAnyRule(q.RuleKeys,
		"seat.transfer_burst", "ip.seat_transfer_burst",
		"license.device_churn", "device.multi_license_transfer",
	) {
		if err := s.addDeviceTransferMetrics(ctx, q, windows, now, out); err != nil {
			return nil, err
		}
	}

	// Latest accepted custom signal in each window.
	if err := s.addCustomSignalMetrics(ctx, q, windows, now, out); err != nil {
		return nil, err
	}
	s.addClientVersionMetrics(ctx, q, windows, out)
	return out, nil
}

// addClientVersionMetrics is intentionally best-effort: five of the six
// facts it needs come from optional product/release configuration, and a
// lookup failure must leave unknown values unmatched rather than failing
// the whole risk evaluation. The query runs only when a policy actually
// references a client-version rule.
func (s *Store) addClientVersionMetrics(ctx context.Context, q RiskMetricQuery, windows []string, out risk.MetricsByWindow) {
	if q.ProductID == "" || !hasAnyRule(q.RuleKeys, "client.outdated_version", "client.unsupported_version") {
		return
	}
	clientVersion, clientKnown := risk.NormalizeClientVersion(q.ClientVersion)
	minimumRaw := ""
	if err := s.DB.NewRaw(`SELECT minimum_supported_version FROM products WHERE id = ?`, q.ProductID).Scan(ctx, &minimumRaw); err != nil {
		minimumRaw = ""
	}
	minimumVersion, minimumKnown := risk.NormalizeClientVersion(minimumRaw)

	latestVersion := ""
	if hasAnyRule(q.RuleKeys, "client.outdated_version") {
		rows, err := s.LatestPublishedVersions(ctx, q.ProductID)
		if err == nil {
			best, stable := "", ""
			for _, row := range rows {
				v, ok := risk.NormalizeClientVersion(row.Version)
				if !ok {
					continue
				}
				if best == "" || risk.ClientVersionBelow(best, v) {
					best = v
				}
				if row.Channel == model.ReleaseChannelStable &&
					(stable == "" || risk.ClientVersionBelow(stable, v)) {
					stable = v
				}
			}
			latestVersion = stable
			if latestVersion == "" {
				latestVersion = best
			}
		}
	}

	for _, w := range windows {
		m := out[w]
		m["client_version_known"] = clientKnown
		m["client_below_supported"] = false
		m["client_outdated"] = false
		if clientKnown {
			m["client_version"] = clientVersion
		}
		if minimumKnown {
			m["minimum_supported_version"] = minimumVersion
			if clientKnown {
				m["client_below_supported"] = risk.ClientVersionBelow(clientVersion, minimumVersion)
			}
		}
		if latestVersion != "" {
			m["latest_release_version"] = latestVersion
			if clientKnown {
				m["client_outdated"] = risk.ClientVersionBelow(clientVersion, latestVersion)
			}
		}
	}
}

func hasAnyRule(keys []string, wanted ...string) bool {
	for _, key := range keys {
		for _, candidate := range wanted {
			if key == candidate {
				return true
			}
		}
	}
	return false
}

func mergeMetricMax(metrics map[string]any, key string, value int64) {
	metrics[key] = max(int64(metricInt(metrics[key])), value)
}

func (s *Store) addDeviceTransferMetrics(ctx context.Context, q RiskMetricQuery, windows []string, now time.Time, out risk.MetricsByWindow) error {
	for _, w := range windows {
		since := now.Add(-windowDuration(w))
		metrics := out[w]
		if q.LicenseID != "" {
			var agg struct {
				Transfers       int64 `bun:"transfers"`
				Attempts        int64 `bun:"attempts"`
				Denied          int64 `bun:"denied"`
				DistinctDevices int64 `bun:"distinct_devices"`
				DistinctIPs     int64 `bun:"distinct_ips"`
			}
			if err := s.DB.NewRaw(`SELECT
				COUNT(*) FILTER (WHERE decision = 'allowed') AS transfers,
				COUNT(*) AS attempts,
				COUNT(*) FILTER (WHERE decision <> 'allowed') AS denied,
				COUNT(DISTINCT device_ref) FILTER (WHERE decision = 'allowed' AND device_ref <> '') AS distinct_devices,
				COUNT(DISTINCT ip_address) FILTER (WHERE decision = 'allowed' AND ip_address <> '') AS distinct_ips
				FROM device_transfer_events
				WHERE license_id = ? AND created_at >= ?`, q.LicenseID, since).Scan(ctx, &agg); err != nil {
				return err
			}
			mergeMetricMax(metrics, "transfers", agg.Transfers)
			mergeMetricMax(metrics, "transfer_attempts", agg.Attempts)
			mergeMetricMax(metrics, "transfer_denied_count", agg.Denied)
			mergeMetricMax(metrics, "distinct_devices", agg.DistinctDevices)
			mergeMetricMax(metrics, "distinct_ips", agg.DistinctIPs)
		}
		if ip, ok := ippolicy.Normalize(q.IPAddress); ok && ip != "" {
			var agg struct {
				Transfers        int64 `bun:"transfers"`
				Attempts         int64 `bun:"attempts"`
				Denied           int64 `bun:"denied"`
				DistinctLicenses int64 `bun:"distinct_licenses"`
				DistinctDevices  int64 `bun:"distinct_devices"`
			}
			if err := s.DB.NewRaw(`SELECT
				COUNT(*) FILTER (WHERE decision = 'allowed') AS transfers,
				COUNT(*) AS attempts,
				COUNT(*) FILTER (WHERE decision <> 'allowed') AS denied,
				COUNT(DISTINCT license_id) FILTER (WHERE decision = 'allowed') AS distinct_licenses,
				COUNT(DISTINCT device_ref) FILTER (WHERE decision = 'allowed' AND device_ref <> '') AS distinct_devices
				FROM device_transfer_events
				WHERE ip_address = ? AND created_at >= ?`, ip, since).Scan(ctx, &agg); err != nil {
				return err
			}
			mergeMetricMax(metrics, "transfers", agg.Transfers)
			mergeMetricMax(metrics, "transfer_attempts", agg.Attempts)
			mergeMetricMax(metrics, "transfer_denied_count", agg.Denied)
			mergeMetricMax(metrics, "distinct_licenses", agg.DistinctLicenses)
			mergeMetricMax(metrics, "distinct_devices", agg.DistinctDevices)
		}
		if q.ProductID != "" && q.DeviceRef != "" {
			var agg struct {
				Transfers        int64 `bun:"transfers"`
				Attempts         int64 `bun:"attempts"`
				Denied           int64 `bun:"denied"`
				DistinctLicenses int64 `bun:"distinct_licenses"`
			}
			if err := s.DB.NewRaw(`SELECT
				COUNT(*) FILTER (WHERE decision = 'allowed') AS transfers,
				COUNT(*) AS attempts,
				COUNT(*) FILTER (WHERE decision <> 'allowed') AS denied,
				COUNT(DISTINCT license_id) FILTER (WHERE decision = 'allowed') AS distinct_licenses
				FROM device_transfer_events
				WHERE product_id = ? AND device_ref = ? AND created_at >= ?`,
				q.ProductID, q.DeviceRef, since).Scan(ctx, &agg); err != nil {
				return err
			}
			mergeMetricMax(metrics, "transfers", agg.Transfers)
			mergeMetricMax(metrics, "transfer_attempts", agg.Attempts)
			mergeMetricMax(metrics, "transfer_denied_count", agg.Denied)
			mergeMetricMax(metrics, "distinct_licenses", agg.DistinctLicenses)
		}
	}
	return nil
}

func riskLabelApplies(l *model.RiskIPLabel, productID, planID, licenseID string) bool {
	switch l.ScopeType {
	case risk.ScopeSystem:
		return true
	case risk.ScopeProduct:
		return productID != "" && l.ScopeID == productID
	case risk.ScopePlan:
		return planID != "" && l.ScopeID == planID
	case risk.ScopeLicense:
		return licenseID != "" && l.ScopeID == licenseID
	default:
		return false
	}
}

func metricInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

func (s *Store) addCustomSignalMetrics(ctx context.Context, q RiskMetricQuery, windows []string, now time.Time, out risk.MetricsByWindow) error {
	customKeys := make([]string, 0)
	for _, key := range q.RuleKeys {
		if strings.HasPrefix(key, "custom.") {
			customKeys = append(customKeys, key)
		}
	}
	if len(customKeys) == 0 || len(windows) == 0 {
		return nil
	}
	minDuration := 7 * 24 * time.Hour
	for _, w := range windows {
		minDuration = min(minDuration, windowDuration(w))
	}
	since := now.Add(-minDuration)
	query := `SELECT signal_type, value, severity, context, occurred_at, product_id
		FROM risk_signals
		WHERE signal_type IN (?) AND occurred_at >= ?`
	args := []any{bun.List(customKeys), since}
	if q.ProductID != "" {
		query += " AND product_id = ?"
		args = append(args, q.ProductID)
	}
	subjectClauses := make([]string, 0, 3)
	if q.LicenseID != "" {
		subjectClauses = append(subjectClauses, "(license_id = ? AND ? <> '')")
		args = append(args, q.LicenseID, q.LicenseID)
	}
	if q.IPAddress != "" {
		subjectClauses = append(subjectClauses, "(ip_address = ? AND ? <> '')")
		args = append(args, q.IPAddress, q.IPAddress)
	}
	if q.ProductID != "" && q.DeviceRef != "" {
		subjectClauses = append(subjectClauses, "(product_id = ? AND device_ref = ?)")
		args = append(args, q.ProductID, q.DeviceRef)
	}
	if len(subjectClauses) == 0 {
		return nil
	}
	query += " AND (" + strings.Join(subjectClauses, " OR ") + ") ORDER BY occurred_at DESC LIMIT 200"
	var rows []struct {
		SignalType string         `bun:"signal_type"`
		Value      *float64       `bun:"value"`
		Severity   string         `bun:"severity"`
		Context    map[string]any `bun:"type:jsonb"`
		OccurredAt time.Time      `bun:"occurred_at"`
		ProductID  string         `bun:"product_id"`
	}
	if err := s.DB.NewRaw(query, args...).Scan(ctx, &rows); err != nil {
		return err
	}
	byWindow := make(map[string]map[string]struct {
		Value    *float64
		Severity string
	}, len(windows))
	for _, w := range windows {
		byWindow[w] = make(map[string]struct {
			Value    *float64
			Severity string
		})
	}
	for _, r := range rows {
		for _, w := range windows {
			if r.OccurredAt.Before(now.Add(-windowDuration(w))) {
				continue
			}
			if _, seen := byWindow[w][r.SignalType]; seen {
				continue
			}
			byWindow[w][r.SignalType] = struct {
				Value    *float64
				Severity string
			}{Value: r.Value, Severity: r.Severity}
		}
	}
	for _, key := range customKeys {
		for _, w := range windows {
			row, ok := byWindow[w][key]
			if !ok {
				continue
			}
			metrics := map[string]any{"signal_severity": row.Severity}
			if row.Value != nil {
				metrics["signal_value"] = *row.Value
			}
			// Each custom rule receives its own named sub-context so
			// unrelated custom signal types cannot overwrite the
			// signal_value/signal_severity fields.
			out[w][key] = metrics
		}
	}
	return nil
}

func severityOrValue(v *float64, severity string) any {
	if v != nil {
		return *v
	}
	return severity
}

func sumRiskMetricWindows(ctx context.Context, db *bun.DB, scopeType, scopeID string, windows []string, now time.Time) (map[string]map[string]int64, error) {
	out := make(map[string]map[string]int64, len(windows))
	if len(windows) == 0 {
		return out, nil
	}
	selects := []string{"metric"}
	args := make([]any, 0, len(windows)+3)
	minSince := now
	for i, w := range windows {
		since := now.Add(-windowDuration(w))
		if since.Before(minSince) {
			minSince = since
		}
		selects = append(selects, fmt.Sprintf("COALESCE(SUM(value) FILTER (WHERE bucket_start >= ?), 0) AS w%d", i))
		args = append(args, since)
	}
	query := "SELECT " + strings.Join(selects, ", ") +
		" FROM risk_metric_buckets WHERE scope_type = ? AND scope_id = ? AND bucket_start >= ? GROUP BY metric"
	args = append(args, scopeType, scopeID, minSince)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var metric string
		values := make([]int64, len(windows))
		dest := make([]any, 0, len(windows)+1)
		dest = append(dest, &metric)
		for i := range values {
			dest = append(dest, &values[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		for i, w := range windows {
			if out[w] == nil {
				out[w] = make(map[string]int64)
			}
			out[w][metric] = values[i]
		}
	}
	return out, rows.Err()
}

func uniqueWindows(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, w := range in {
		if _, ok := risk.WindowDuration(w); !ok {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out
}

func windowDuration(name string) time.Duration {
	d, _ := risk.WindowDuration(name)
	if d <= 0 {
		return 15 * time.Minute
	}
	return d
}

func subnetKey(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is4() {
		p, _ := addr.Prefix(24)
		return p.String()
	}
	p, _ := addr.Prefix(64)
	return p.String()
}

// RecomputeLicenseRiskState builds the derived score/state from active
// events, signals and restrictions. It never changes License.Status.
func (s *Store) RecomputeLicenseRiskState(ctx context.Context, licenseID string, halfLife time.Duration) (*model.LicenseRiskState, error) {
	if halfLife <= 0 {
		halfLife = 24 * time.Hour
	}
	now := time.Now().UTC()
	var openEvents int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_events WHERE license_id = ? AND status IN ('open','acknowledged')`, licenseID).Scan(ctx, &openEvents); err != nil {
		return nil, err
	}
	var openCases int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_cases WHERE subject_type = 'license' AND subject_id = ? AND status <> 'closed'`, licenseID).Scan(ctx, &openCases); err != nil {
		return nil, err
	}
	var restrictions int
	if err := s.DB.NewRaw(`SELECT count(*) FROM risk_restrictions WHERE subject_type = 'license' AND subject_id = ? AND status = 'active' AND starts_at <= ? AND expires_at > ?`, licenseID, now, now).Scan(ctx, &restrictions); err != nil {
		return nil, err
	}
	var signals []struct {
		ScoreDelta int       `bun:"score_delta"`
		OccurredAt time.Time `bun:"occurred_at"`
	}
	if err := s.DB.NewRaw(`SELECT s.score_delta, s.occurred_at
		FROM risk_signals s LEFT JOIN risk_events e ON e.id = s.event_id
		WHERE s.license_id = ? AND s.created_at >= ? AND s.score_delta > 0
		  AND (s.expires_at IS NULL OR s.expires_at > ?)
		  AND (s.event_id IS NULL OR e.status IN ('open','acknowledged'))
		ORDER BY s.occurred_at DESC`, licenseID, now.Add(-7*24*time.Hour), now).Scan(ctx, &signals); err != nil {
		return nil, err
	}
	scoreFloat := 0.0
	var lastRisk *time.Time
	for _, sig := range signals {
		age := now.Sub(sig.OccurredAt)
		if age < 0 {
			age = 0
		}
		scoreFloat += float64(sig.ScoreDelta) * math.Pow(0.5, float64(age)/float64(halfLife))
		if lastRisk == nil || sig.OccurredAt.After(*lastRisk) {
			t := sig.OccurredAt
			lastRisk = &t
		}
	}
	score := int(math.Round(scoreFloat))
	if restrictions > 0 {
		score = max(score, 80)
	}
	if score > 100 {
		score = 100
	}
	state := risk.ScoreState(score)
	if restrictions > 0 {
		state = risk.StateRestricted
	}
	if lastRisk == nil {
		var latest *time.Time
		_ = s.DB.NewRaw(`SELECT MAX(last_seen_at) FROM risk_events WHERE license_id = ?`, licenseID).Scan(ctx, &latest)
		lastRisk = latest
	}
	stateRow := &model.LicenseRiskState{
		LicenseID: licenseID, RiskScore: score, RiskState: state,
		OpenEvents: openEvents, OpenCases: openCases, LastRiskAt: lastRisk,
		ScoreUpdatedAt: now,
	}
	if _, err := s.DB.NewInsert().Model(stateRow).
		On("CONFLICT (license_id) DO UPDATE").
		Set("risk_score = EXCLUDED.risk_score").
		Set("risk_state = EXCLUDED.risk_state").
		Set("open_events = EXCLUDED.open_events").
		Set("open_cases = EXCLUDED.open_cases").
		Set("last_risk_at = EXCLUDED.last_risk_at").
		Set("score_updated_at = EXCLUDED.score_updated_at").
		Exec(ctx); err != nil {
		return nil, err
	}
	return stateRow, nil
}

type RiskPruneResult struct {
	Decisions     int64
	Events        int64
	Signals       int64
	MetricBuckets int64
	ClosedCases   int64
	Expired       int64
	Escalations   int64
	Transitions   int64
}

// PruneRiskCenter applies the configured retention windows. Open events
// and cases are never deleted automatically.
func (s *Store) PruneRiskCenter(ctx context.Context, eventRetention, decisionRetention time.Duration) (RiskPruneResult, error) {
	var out RiskPruneResult
	now := time.Now().UTC()
	expired, err := s.ExpireRiskRestrictions(ctx)
	if err != nil {
		return out, err
	}
	out.Expired = expired
	res, err := s.DB.NewDelete().Model((*model.RiskDecision)(nil)).
		Where("created_at < ?", now.Add(-decisionRetention)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.Decisions, _ = res.RowsAffected()
	res, err = s.DB.NewDelete().Model((*model.RiskEvent)(nil)).
		Where("status IN ('resolved','dismissed') AND updated_at < ?", now.Add(-eventRetention)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.Events, _ = res.RowsAffected()
	res, err = s.DB.NewRaw(`DELETE FROM risk_signals s
		WHERE s.occurred_at < ?
		  AND (s.event_id IS NULL OR NOT EXISTS (
		    SELECT 1 FROM risk_events e
		    WHERE e.id = s.event_id AND e.status IN ('open','acknowledged')
		  ))`, now.Add(-eventRetention)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.Signals, _ = res.RowsAffected()
	res, err = s.DB.NewDelete().Model((*model.RiskMetricBucket)(nil)).
		Where("bucket_start < ?", now.Add(-8*24*time.Hour)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.MetricBuckets, _ = res.RowsAffected()
	res, err = s.DB.NewDelete().Model((*model.RiskCase)(nil)).
		Where("status = 'closed' AND updated_at < ?", now.Add(-eventRetention)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.ClosedCases, _ = res.RowsAffected()
	res, err = s.DB.NewDelete().Model((*model.RiskEscalationState)(nil)).
		Where("reset_at <= ?", now).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.Escalations, _ = res.RowsAffected()
	res, err = s.DB.NewDelete().Model((*model.RiskEscalationTransition)(nil)).
		Where("created_at < ?", now.Add(-eventRetention)).Exec(ctx)
	if err != nil {
		return out, err
	}
	out.Transitions, _ = res.RowsAffected()
	return out, nil
}
