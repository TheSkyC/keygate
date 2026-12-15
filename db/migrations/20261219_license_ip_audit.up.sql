-- License-level IP audit and policy foundation.
--
-- IP addresses are stored as canonical TEXT to stay consistent with the
-- existing activation/audit columns. Application code normalizes every
-- address through net/netip before writing it.
ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS ip_whitelist_enabled BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS device_seat_ip_limit_enabled BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE activations
    ADD COLUMN IF NOT EXISTS last_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE activations
    ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

ALTER TABLE device_seats
    ADD COLUMN IF NOT EXISTS claim_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE device_seats
    ADD COLUMN IF NOT EXISTS last_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE device_seats
    ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS license_ip_allowlist (
    id          TEXT PRIMARY KEY,
    license_id  TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    cidr        TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (license_id, cidr)
);

CREATE INDEX IF NOT EXISTS idx_license_ip_allowlist_license
    ON license_ip_allowlist(license_id);

CREATE TABLE IF NOT EXISTS license_ip_events (
    id             TEXT PRIMARY KEY,
    license_id     TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    activation_id  TEXT REFERENCES activations(id) ON DELETE SET NULL,
    device_seat_id TEXT REFERENCES device_seats(id) ON DELETE SET NULL,
    device_ref     TEXT NOT NULL DEFAULT '',
    action         TEXT NOT NULL,
    outcome        TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'failed')),
    reason_code    TEXT NOT NULL DEFAULT '',
    ip_address     TEXT NOT NULL,
    peer_ip        TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_license_ip_events_license_created
    ON license_ip_events(license_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_license_ip_events_license_ip_created
    ON license_ip_events(license_id, ip_address, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_license_ip_events_blocked
    ON license_ip_events(license_id, created_at DESC) WHERE outcome = 'blocked';

CREATE TABLE IF NOT EXISTS license_ip_summary (
    license_id     TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    ip_address     TEXT NOT NULL,
    first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    use_count      BIGINT NOT NULL DEFAULT 0,
    blocked_count  BIGINT NOT NULL DEFAULT 0,
    last_action    TEXT NOT NULL DEFAULT '',
    last_outcome   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (license_id, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_license_ip_summary_license_last_seen
    ON license_ip_summary(license_id, last_seen_at DESC);

-- Best-effort backfill from the existing activation IP. Invalid legacy
-- values are left empty rather than failing the migration.
CREATE OR REPLACE FUNCTION keygate_migration_normalize_ip_20261219(raw TEXT) RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE
    normalized TEXT;
BEGIN
    IF raw IS NULL OR btrim(raw) = '' THEN
        RETURN '';
    END IF;
    normalized := host(btrim(raw)::inet);
    IF normalized LIKE '::ffff:%' AND position(':' IN substr(normalized, 8)) = 0 THEN
        normalized := substr(normalized, 8);
    END IF;
    RETURN normalized;
EXCEPTION WHEN others THEN
    RETURN '';
END;
$$;

UPDATE activations
   SET last_ip = keygate_migration_normalize_ip_20261219(ip_address),
       last_seen_at = CASE
           WHEN keygate_migration_normalize_ip_20261219(ip_address) <> ''
           THEN last_verified
           ELSE NULL
       END
 WHERE ip_address <> '';

UPDATE device_seats ds
   SET claim_ip = a.last_ip,
       last_ip = a.last_ip,
       last_seen_at = CASE WHEN a.last_ip <> '' THEN a.last_seen_at ELSE NULL END
  FROM activations a
 WHERE a.device_seat_id = ds.id
   AND a.last_ip <> '';

DROP FUNCTION keygate_migration_normalize_ip_20261219(TEXT);
