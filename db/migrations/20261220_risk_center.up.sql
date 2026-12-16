-- IP / device risk center.
--
-- The risk center is an additive layer over the existing license IP audit,
-- allowlist and device-seat rules. It never replaces license_ip_allowlist and
-- does not alter license lifecycle status. Every rule and policy is stored as
-- validated JSON; raw IPs are normalized by internal/ippolicy before storage.

CREATE TABLE IF NOT EXISTS risk_policies (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    scope_type        TEXT NOT NULL CHECK (scope_type IN ('system', 'product', 'plan', 'license')),
    scope_id          TEXT NOT NULL DEFAULT '',
    enabled           BOOLEAN NOT NULL DEFAULT false,
    priority          INTEGER NOT NULL DEFAULT 0,
    active_version_id TEXT,
    created_by        TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((scope_type = 'system' AND scope_id = '') OR (scope_type <> 'system' AND scope_id <> ''))
);

CREATE INDEX IF NOT EXISTS idx_risk_policies_scope_enabled
    ON risk_policies(scope_type, scope_id, enabled);

CREATE TABLE IF NOT EXISTS risk_policy_versions (
    id             TEXT PRIMARY KEY,
    policy_id      TEXT NOT NULL REFERENCES risk_policies(id) ON DELETE CASCADE,
    version        INTEGER NOT NULL CHECK (version > 0),
    schema_version INTEGER NOT NULL DEFAULT 1,
    mode           TEXT NOT NULL CHECK (mode IN ('observe', 'alert', 'enforce')),
    rules          JSONB NOT NULL DEFAULT '[]'::jsonb,
    note           TEXT NOT NULL DEFAULT '',
    checksum       TEXT NOT NULL,
    created_by     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (policy_id, version)
);

CREATE INDEX IF NOT EXISTS idx_risk_policy_versions_policy
    ON risk_policy_versions(policy_id, version DESC);

CREATE TABLE IF NOT EXISTS risk_ip_labels (
    id          TEXT PRIMARY KEY,
    scope_type  TEXT NOT NULL CHECK (scope_type IN ('system', 'product', 'plan', 'license')),
    scope_id    TEXT NOT NULL DEFAULT '',
    label       TEXT NOT NULL CHECK (label IN ('trusted_egress', 'shared_nat', 'watch')),
    cidr        TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((scope_type = 'system' AND scope_id = '') OR (scope_type <> 'system' AND scope_id <> '')),
    UNIQUE (scope_type, scope_id, label, cidr)
);

CREATE INDEX IF NOT EXISTS idx_risk_ip_labels_scope
    ON risk_ip_labels(scope_type, scope_id, label);

CREATE TABLE IF NOT EXISTS risk_restrictions (
    id                TEXT PRIMARY KEY,
    subject_type      TEXT NOT NULL CHECK (subject_type IN ('license', 'ip', 'device', 'activation')),
    subject_id        TEXT NOT NULL,
    action            TEXT NOT NULL CHECK (action IN (
                          'throttle', 'require_review', 'block_activation',
                          'block_seat_claim', 'block_verify', 'block_download'
                      )),
    reason            TEXT NOT NULL,
    source            TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'rule')),
    policy_id         TEXT REFERENCES risk_policies(id) ON DELETE SET NULL,
    policy_version_id TEXT REFERENCES risk_policy_versions(id) ON DELETE SET NULL,
    starts_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked')),
    created_by        TEXT NOT NULL DEFAULT '',
    revoked_by        TEXT NOT NULL DEFAULT '',
    revoked_at        TIMESTAMPTZ,
    revoked_reason    TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at > starts_at),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_risk_restrictions_subject_active
    ON risk_restrictions(subject_type, subject_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_risk_restrictions_expiry
    ON risk_restrictions(status, expires_at);

CREATE TABLE IF NOT EXISTS risk_events (
    id                TEXT PRIMARY KEY,
    license_id        TEXT REFERENCES licenses(id) ON DELETE SET NULL,
    product_id        TEXT NOT NULL DEFAULT '',
    activation_id     TEXT REFERENCES activations(id) ON DELETE SET NULL,
    device_seat_id    TEXT REFERENCES device_seats(id) ON DELETE SET NULL,
    device_ref        TEXT NOT NULL DEFAULT '',
    ip_address        TEXT NOT NULL DEFAULT '',
    policy_id         TEXT REFERENCES risk_policies(id) ON DELETE SET NULL,
    policy_version_id TEXT REFERENCES risk_policy_versions(id) ON DELETE SET NULL,
    rule_key          TEXT NOT NULL,
    category          TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status            TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'dismissed')),
    decision          TEXT NOT NULL CHECK (decision IN ('observe', 'notify', 'throttle', 'require_review', 'block', 'restrict')),
    score_delta       INTEGER NOT NULL DEFAULT 0 CHECK (score_delta >= 0 AND score_delta <= 100),
    reason_code       TEXT NOT NULL,
    internal_reason   TEXT NOT NULL DEFAULT '',
    context           JSONB NOT NULL DEFAULT '{}'::jsonb,
    dedupe_key        TEXT NOT NULL,
    occurrences       INTEGER NOT NULL DEFAULT 1,
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_by   TEXT NOT NULL DEFAULT '',
    acknowledged_at   TIMESTAMPTZ,
    resolved_by       TEXT NOT NULL DEFAULT '',
    resolved_at       TIMESTAMPTZ,
    resolution_note   TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_events_status_last_seen
    ON risk_events(status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_events_license_last_seen
    ON risk_events(license_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_events_ip_last_seen
    ON risk_events(ip_address, last_seen_at DESC) WHERE ip_address <> '';
CREATE INDEX IF NOT EXISTS idx_risk_events_device_last_seen
    ON risk_events(product_id, device_ref, last_seen_at DESC) WHERE device_ref <> '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_risk_events_open_dedupe
    ON risk_events(dedupe_key) WHERE status IN ('open', 'acknowledged');

CREATE TABLE IF NOT EXISTS risk_signals (
    id             TEXT PRIMARY KEY,
    event_id       TEXT REFERENCES risk_events(id) ON DELETE SET NULL,
    license_id     TEXT REFERENCES licenses(id) ON DELETE SET NULL,
    product_id     TEXT NOT NULL DEFAULT '',
    activation_id  TEXT REFERENCES activations(id) ON DELETE SET NULL,
    device_seat_id TEXT REFERENCES device_seats(id) ON DELETE SET NULL,
    device_ref     TEXT NOT NULL DEFAULT '',
    ip_address     TEXT NOT NULL DEFAULT '',
    signal_type    TEXT NOT NULL,
    category       TEXT NOT NULL,
    value          DOUBLE PRECISION,
    severity       TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    score_delta    INTEGER NOT NULL DEFAULT 0 CHECK (score_delta >= 0 AND score_delta <= 100),
    context        JSONB NOT NULL DEFAULT '{}'::jsonb,
    dedupe_key     TEXT NOT NULL DEFAULT '',
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_signals_license_occurred
    ON risk_signals(license_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_signals_ip_occurred
    ON risk_signals(ip_address, occurred_at DESC) WHERE ip_address <> '';
CREATE INDEX IF NOT EXISTS idx_risk_signals_device_occurred
    ON risk_signals(product_id, device_ref, occurred_at DESC) WHERE device_ref <> '';
CREATE INDEX IF NOT EXISTS idx_risk_signals_type_occurred
    ON risk_signals(signal_type, occurred_at DESC);

CREATE TABLE IF NOT EXISTS risk_cases (
    id               TEXT PRIMARY KEY,
    product_id       TEXT NOT NULL DEFAULT '',
    subject_type     TEXT NOT NULL CHECK (subject_type IN ('license', 'device', 'ip')),
    subject_id       TEXT NOT NULL,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'closed')),
    assignee_user_id TEXT NOT NULL DEFAULT '',
    summary          TEXT NOT NULL DEFAULT '',
    resolution       TEXT NOT NULL DEFAULT '',
    opened_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_risk_cases_status_updated
    ON risk_cases(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_cases_subject
    ON risk_cases(subject_type, subject_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_cases_product_status
    ON risk_cases(product_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS risk_case_events (
    case_id   TEXT NOT NULL REFERENCES risk_cases(id) ON DELETE CASCADE,
    event_id  TEXT NOT NULL REFERENCES risk_events(id) ON DELETE CASCADE,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_risk_case_events_event
    ON risk_case_events(event_id);

CREATE TABLE IF NOT EXISTS risk_case_notes (
    id         TEXT PRIMARY KEY,
    case_id    TEXT NOT NULL REFERENCES risk_cases(id) ON DELETE CASCADE,
    author_id  TEXT NOT NULL DEFAULT '',
    body       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_case_notes_case
    ON risk_case_notes(case_id, created_at ASC);

CREATE TABLE IF NOT EXISTS risk_decisions (
    id                TEXT PRIMARY KEY,
    trace_id          TEXT NOT NULL,
    license_id        TEXT REFERENCES licenses(id) ON DELETE SET NULL,
    product_id        TEXT NOT NULL DEFAULT '',
    operation         TEXT NOT NULL,
    decision          TEXT NOT NULL,
    reason_code       TEXT NOT NULL,
    policy_version_id TEXT REFERENCES risk_policy_versions(id) ON DELETE SET NULL,
    matched_rule_keys TEXT[] NOT NULL DEFAULT '{}',
    score_before      INTEGER NOT NULL DEFAULT 0,
    score_after       INTEGER NOT NULL DEFAULT 0,
    ip_address        TEXT NOT NULL DEFAULT '',
    device_ref        TEXT NOT NULL DEFAULT '',
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    sampled           BOOLEAN NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_decisions_created
    ON risk_decisions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_decisions_license_created
    ON risk_decisions(license_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_decisions_decision_created
    ON risk_decisions(decision, created_at DESC);

CREATE TABLE IF NOT EXISTS license_risk_state (
    license_id       TEXT PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
    risk_score       INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_state       TEXT NOT NULL DEFAULT 'normal' CHECK (risk_state IN ('normal', 'watch', 'review', 'restricted')),
    open_events      INTEGER NOT NULL DEFAULT 0,
    open_cases       INTEGER NOT NULL DEFAULT 0,
    last_risk_at     TIMESTAMPTZ,
    score_updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_license_risk_state_state_score
    ON license_risk_state(risk_state, risk_score DESC);

CREATE TABLE IF NOT EXISTS risk_device_profiles (
    product_id    TEXT NOT NULL,
    device_ref    TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_ip      TEXT NOT NULL DEFAULT '',
    last_ip       TEXT NOT NULL DEFAULT '',
    license_count INTEGER NOT NULL DEFAULT 0,
    seat_count    INTEGER NOT NULL DEFAULT 0,
    risk_score    INTEGER NOT NULL DEFAULT 0,
    risk_state    TEXT NOT NULL DEFAULT 'normal',
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (product_id, device_ref)
);

CREATE INDEX IF NOT EXISTS idx_risk_device_profiles_last_seen
    ON risk_device_profiles(last_seen_at DESC);

CREATE TABLE IF NOT EXISTS risk_ip_profiles (
    ip_address            TEXT PRIMARY KEY,
    first_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    license_count         INTEGER NOT NULL DEFAULT 0,
    device_count          INTEGER NOT NULL DEFAULT 0,
    request_count         BIGINT NOT NULL DEFAULT 0,
    blocked_count         BIGINT NOT NULL DEFAULT 0,
    risk_score            INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_state            TEXT NOT NULL DEFAULT 'normal' CHECK (risk_state IN ('normal', 'watch', 'review', 'restricted')),
    asn                   TEXT NOT NULL DEFAULT '',
    organization          TEXT NOT NULL DEFAULT '',
    country_code          TEXT NOT NULL DEFAULT '',
    region                TEXT NOT NULL DEFAULT '',
    is_hosting            BOOLEAN NOT NULL DEFAULT false,
    is_proxy              BOOLEAN NOT NULL DEFAULT false,
    is_vpn                BOOLEAN NOT NULL DEFAULT false,
    is_tor                BOOLEAN NOT NULL DEFAULT false,
    is_shared_network     BOOLEAN NOT NULL DEFAULT false,
    is_trusted_egress     BOOLEAN NOT NULL DEFAULT false,
    classification_source TEXT NOT NULL DEFAULT '',
    enriched_at           TIMESTAMPTZ,
    enrichment_expires_at TIMESTAMPTZ,
    note                  TEXT NOT NULL DEFAULT '',
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_ip_profiles_last_seen
    ON risk_ip_profiles(last_seen_at DESC);

CREATE TABLE IF NOT EXISTS risk_metric_buckets (
    bucket_start TIMESTAMPTZ NOT NULL,
    scope_type   TEXT NOT NULL CHECK (scope_type IN ('license', 'ip', 'device')),
    scope_id     TEXT NOT NULL,
    metric       TEXT NOT NULL,
    value        BIGINT NOT NULL DEFAULT 0,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (bucket_start, scope_type, scope_id, metric)
);

CREATE INDEX IF NOT EXISTS idx_risk_metric_buckets_scope_window
    ON risk_metric_buckets(scope_type, scope_id, bucket_start DESC, metric);

-- A device has no raw fingerprint in the risk tables, only the existing
-- non-reversible reference. This link table lets the engine answer
-- "how many licenses has this device used in the window?" without
-- weakening the privacy boundary.
CREATE TABLE IF NOT EXISTS risk_device_ips (
    product_id    TEXT NOT NULL,
    device_ref    TEXT NOT NULL,
    ip_address    TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (product_id, device_ref, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_risk_device_ips_device_last_seen
    ON risk_device_ips(product_id, device_ref, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_device_ips_ip
    ON risk_device_ips(ip_address, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS risk_device_licenses (
    product_id  TEXT NOT NULL,
    device_ref  TEXT NOT NULL,
    license_id  TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (product_id, device_ref, license_id)
);

CREATE INDEX IF NOT EXISTS idx_risk_device_licenses_device_last_seen
    ON risk_device_licenses(product_id, device_ref, last_seen_at DESC);
