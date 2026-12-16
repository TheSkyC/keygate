-- Independent, time-bounded emergency switches. These are intentionally
-- separate from risk rules: an administrator pauses an operation domain
-- explicitly, while dynamic risk evaluation remains fail-open.
CREATE TABLE IF NOT EXISTS emergency_switches (
    id               TEXT PRIMARY KEY,
    operation        TEXT NOT NULL CHECK (operation IN (
                       'activate', 'verify', 'seat_claim', 'usage', 'entitlement',
                       'floating_checkout', 'floating_heartbeat', 'download',
                       'feed', 'signup'
                     )),
    reason           TEXT NOT NULL,
    starts_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    created_by       TEXT NOT NULL DEFAULT '',
    revoked_by       TEXT NOT NULL DEFAULT '',
    revoked_at       TIMESTAMPTZ,
    revoked_reason   TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at > starts_at),
    CHECK (revoked_at IS NULL OR revoked_at >= starts_at)
);

CREATE INDEX IF NOT EXISTS idx_emergency_switches_active
    ON emergency_switches(operation, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_emergency_switches_created
    ON emergency_switches(created_at DESC);
