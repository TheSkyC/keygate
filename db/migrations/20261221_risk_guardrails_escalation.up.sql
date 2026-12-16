-- Risk restriction guardrails and progressive response state.
--
-- These rows are additive control-plane metadata. They never change
-- licenses.status, expiry, or commercial entitlement, and the existing
-- CIDR allowlist and device-seat single-IP constraint keep their own
-- transaction semantics.

ALTER TABLE risk_restrictions
    ADD COLUMN IF NOT EXISTS guardrail_override BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS risk_guardrails (
    scope_type                         TEXT NOT NULL CHECK (scope_type IN ('system', 'product', 'plan', 'license')),
    scope_id                           TEXT NOT NULL DEFAULT '',
    protect_inactive                   BOOLEAN NOT NULL DEFAULT true,
    new_license_protection_minutes     INTEGER NOT NULL DEFAULT 0 CHECK (new_license_protection_minutes BETWEEN 0 AND 43200),
    max_auto_duration_minutes          INTEGER NOT NULL DEFAULT 10080 CHECK (max_auto_duration_minutes BETWEEN 1 AND 129600),
    allow_manual_override              BOOLEAN NOT NULL DEFAULT true,
    updated_by                         TEXT NOT NULL DEFAULT '',
    created_at                         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope_type, scope_id),
    CHECK ((scope_type = 'system' AND scope_id = '') OR (scope_type <> 'system' AND scope_id <> ''))
);

CREATE INDEX IF NOT EXISTS idx_risk_guardrails_updated
    ON risk_guardrails(updated_at DESC);

-- Per-subject, per-rule progressive response state. A state row is
-- reconstructed when it expires after a quiet period; it is never the
-- source of truth for a license's lifecycle.
CREATE TABLE IF NOT EXISTS risk_escalation_states (
    subject_type          TEXT NOT NULL CHECK (subject_type IN ('license', 'ip', 'device')),
    subject_id            TEXT NOT NULL,
    rule_key              TEXT NOT NULL,
    operation             TEXT NOT NULL DEFAULT '',
    policy_id             TEXT NOT NULL DEFAULT '',
    policy_version_id     TEXT NOT NULL DEFAULT '',
    tier                  INTEGER NOT NULL DEFAULT 1 CHECK (tier >= 1),
    violation_count       BIGINT NOT NULL DEFAULT 1 CHECK (violation_count >= 1),
    window_started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_triggered_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    reset_at              TIMESTAMPTZ NOT NULL,
    last_decision         TEXT NOT NULL DEFAULT 'observe',
    last_action           TEXT NOT NULL DEFAULT 'observe',
    active_restriction_id TEXT NOT NULL DEFAULT '',
    active_until          TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (subject_type, subject_id, rule_key, operation)
);

CREATE INDEX IF NOT EXISTS idx_risk_escalation_reset
    ON risk_escalation_states(reset_at);
CREATE INDEX IF NOT EXISTS idx_risk_escalation_subject
    ON risk_escalation_states(subject_type, subject_id, updated_at DESC);

-- Transition history powers admin reporting without turning the
-- reconstructible current-state table into an audit log.
CREATE TABLE IF NOT EXISTS risk_escalation_transitions (
    id                TEXT PRIMARY KEY,
    subject_type      TEXT NOT NULL CHECK (subject_type IN ('license', 'ip', 'device')),
    subject_id        TEXT NOT NULL,
    rule_key          TEXT NOT NULL,
    operation         TEXT NOT NULL DEFAULT '',
    from_tier         INTEGER NOT NULL DEFAULT 0,
    to_tier           INTEGER NOT NULL DEFAULT 0,
    violation_count   BIGINT NOT NULL DEFAULT 0,
    decision          TEXT NOT NULL,
    action            TEXT NOT NULL DEFAULT '',
    guardrail_applied BOOLEAN NOT NULL DEFAULT false,
    policy_id         TEXT NOT NULL DEFAULT '',
    policy_version_id TEXT NOT NULL DEFAULT '',
    reason            TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_risk_escalation_transitions_created
    ON risk_escalation_transitions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_escalation_transitions_subject
    ON risk_escalation_transitions(subject_type, subject_id, created_at DESC);
