ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_activation_term_minutes_check;
ALTER TABLE licenses DROP COLUMN IF EXISTS activation_term_minutes;
ALTER TABLE plans DROP CONSTRAINT IF EXISTS plans_activation_term_minutes_check;
ALTER TABLE plans DROP COLUMN IF EXISTS activation_term_minutes;
