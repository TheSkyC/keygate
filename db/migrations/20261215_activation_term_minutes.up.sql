-- A finite activation-started term is stored in minutes so plans can sell
-- pass durations shorter than a day. activation_term_days remains for
-- compatibility with older API clients; new writes keep it as the whole-day
-- representation of this value.
ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS activation_term_minutes INTEGER NOT NULL DEFAULT 0;

UPDATE plans
SET activation_term_minutes = activation_term_days * 1440
WHERE activation_term_minutes = 0
  AND activation_term_days > 0;

ALTER TABLE plans
    ADD CONSTRAINT plans_activation_term_minutes_check
    CHECK (
        activation_term_minutes >= 0
        AND activation_term_minutes <= 5256000
        AND (activation_term_minutes = 0 OR license_type = 'perpetual')
    );

ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS activation_term_minutes INTEGER NOT NULL DEFAULT 0;

UPDATE licenses
SET activation_term_minutes = activation_term_days * 1440
WHERE activation_term_minutes = 0
  AND activation_term_days > 0;

ALTER TABLE licenses
    ADD CONSTRAINT licenses_activation_term_minutes_check
    CHECK (
        activation_term_minutes >= 0
        AND activation_term_minutes <= 5256000
    );
