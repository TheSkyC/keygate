-- Device-transfer policies and attempt journal.
--
-- The policy belongs to the commercial/lifecycle layer rather than the
-- dynamic risk engine: it can deny a device release, request review, or
-- require a cooldown. It never changes licence.status, expiry or
-- entitlement. IP addresses are recorded only as risk/audit context and
-- never become device identity.

CREATE TABLE IF NOT EXISTS device_transfer_policies (
    scope_type             TEXT NOT NULL CHECK (scope_type IN ('system', 'product', 'plan', 'license')),
    scope_id               TEXT NOT NULL DEFAULT '',
    allow_transfer         BOOLEAN NOT NULL DEFAULT true,
    cooldown_seconds       INTEGER NOT NULL DEFAULT 0 CHECK (cooldown_seconds BETWEEN 0 AND 2592000),
    quota_limit            INTEGER NOT NULL DEFAULT 0 CHECK (quota_limit BETWEEN 0 AND 1000),
    quota_window_minutes   INTEGER NOT NULL DEFAULT 1440 CHECK (quota_window_minutes BETWEEN 1 AND 43200),
    over_limit_action      TEXT NOT NULL DEFAULT 'deny' CHECK (over_limit_action IN ('deny', 'review')),
    updated_by             TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope_type, scope_id),
    CHECK ((scope_type = 'system' AND scope_id = '') OR (scope_type <> 'system' AND scope_id <> ''))
);

CREATE INDEX IF NOT EXISTS idx_device_transfer_policies_updated
    ON device_transfer_policies(updated_at DESC);

CREATE TABLE IF NOT EXISTS device_transfer_events (
    id                TEXT PRIMARY KEY,
    license_id        TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    product_id        TEXT NOT NULL DEFAULT '',
    device_ref        TEXT NOT NULL DEFAULT '',
    ip_address        TEXT NOT NULL DEFAULT '',
    decision          TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'review_required')),
    reason_code       TEXT NOT NULL DEFAULT '',
    policy_scope_type TEXT NOT NULL DEFAULT '',
    policy_scope_id   TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_device_transfer_events_license
    ON device_transfer_events(license_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_transfer_events_product
    ON device_transfer_events(product_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_transfer_events_ip
    ON device_transfer_events(ip_address, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_transfer_events_device
    ON device_transfer_events(product_id, device_ref, created_at DESC);
