DROP INDEX IF EXISTS idx_license_ip_summary_license_last_seen;
DROP TABLE IF EXISTS license_ip_summary;

DROP INDEX IF EXISTS idx_license_ip_events_blocked;
DROP INDEX IF EXISTS idx_license_ip_events_license_ip_created;
DROP INDEX IF EXISTS idx_license_ip_events_license_created;
DROP TABLE IF EXISTS license_ip_events;

DROP INDEX IF EXISTS idx_license_ip_allowlist_license;
DROP TABLE IF EXISTS license_ip_allowlist;

ALTER TABLE device_seats DROP COLUMN IF EXISTS last_seen_at;
ALTER TABLE device_seats DROP COLUMN IF EXISTS last_ip;
ALTER TABLE device_seats DROP COLUMN IF EXISTS claim_ip;

ALTER TABLE activations DROP COLUMN IF EXISTS last_seen_at;
ALTER TABLE activations DROP COLUMN IF EXISTS last_ip;

ALTER TABLE licenses DROP COLUMN IF EXISTS device_seat_ip_limit_enabled;
ALTER TABLE licenses DROP COLUMN IF EXISTS ip_whitelist_enabled;

DROP FUNCTION IF EXISTS keygate_migration_normalize_ip_20261219(TEXT);
