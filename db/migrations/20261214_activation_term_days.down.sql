ALTER TABLE licenses DROP COLUMN IF EXISTS activated_at;
ALTER TABLE licenses DROP COLUMN IF EXISTS activation_term_days;
ALTER TABLE plans DROP COLUMN IF EXISTS activation_term_days;
