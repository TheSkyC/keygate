-- A positive activation term starts a finite licence term only when the
-- licence's first device activates. Zero keeps the existing behaviour:
-- the plan does not derive an expiry from activation.
--
-- Existing rows deliberately receive zero. This migration does not
-- invent a deadline for licences already issued; an operator can enable
-- the term on a plan and then explicitly apply it to unactivated cards.
ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS activation_term_days INTEGER NOT NULL DEFAULT 0;

ALTER TABLE plans
    ADD CONSTRAINT plans_activation_term_days_check
    CHECK (
        activation_term_days >= 0
        AND activation_term_days <= 3650
        AND (activation_term_days = 0 OR license_type = 'perpetual')
    );

ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS activation_term_days INTEGER NOT NULL DEFAULT 0;

ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ;

ALTER TABLE licenses
    ADD CONSTRAINT licenses_activation_term_days_check
    CHECK (activation_term_days >= 0 AND activation_term_days <= 3650);
