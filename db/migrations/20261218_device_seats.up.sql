-- Device-seat activation terms keep the old licence-wide countdown as the
-- default, while allowing a shared key to give each device its own term.
ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS activation_term_scope TEXT NOT NULL DEFAULT 'license';

ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS activation_term_scope TEXT NOT NULL DEFAULT 'license';

ALTER TABLE plans DROP CONSTRAINT IF EXISTS plans_activation_term_scope_check;
ALTER TABLE plans ADD CONSTRAINT plans_activation_term_scope_check
    CHECK (
        activation_term_scope IN ('license', 'device')
        AND (
            activation_term_scope = 'license'
            OR (
                license_type = 'perpetual'
                AND activation_term_minutes > 0
                AND max_activations > 0
            )
        )
    );

ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_activation_term_scope_check;
ALTER TABLE licenses ADD CONSTRAINT licenses_activation_term_scope_check
    CHECK (
        activation_term_scope IN ('license', 'device')
        AND (activation_term_scope = 'license' OR activation_term_minutes > 0)
    );

CREATE TABLE IF NOT EXISTS device_seats (
    id                      TEXT PRIMARY KEY,
    license_id              TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    seat_no                 INTEGER NOT NULL CHECK (seat_no > 0),
    device_identifier       TEXT NOT NULL,
    identifier_type         TEXT NOT NULL DEFAULT '',
    device_label            TEXT NOT NULL DEFAULT '',
    activation_term_minutes INTEGER NOT NULL CHECK (activation_term_minutes > 0),
    activated_at            TIMESTAMPTZ NOT NULL,
    valid_until             TIMESTAMPTZ NOT NULL,
    expiry_source           TEXT NOT NULL DEFAULT 'automatic'
                            CHECK (expiry_source IN ('automatic', 'manual')),
    expiry_note             TEXT NOT NULL DEFAULT '',
    revoked_at              TIMESTAMPTZ,
    last_verified_at        TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (license_id, device_identifier),
    UNIQUE (license_id, seat_no)
);

CREATE INDEX IF NOT EXISTS idx_device_seats_license
    ON device_seats(license_id);
CREATE INDEX IF NOT EXISTS idx_device_seats_expiry
    ON device_seats(license_id, valid_until);
CREATE INDEX IF NOT EXISTS idx_device_seats_revoked
    ON device_seats(license_id, revoked_at);

ALTER TABLE activations
    ADD COLUMN IF NOT EXISTS device_seat_id TEXT REFERENCES device_seats(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_activations_device_seat
    ON activations(device_seat_id) WHERE device_seat_id IS NOT NULL;
