DROP INDEX IF EXISTS idx_activations_device_seat;
ALTER TABLE activations DROP COLUMN IF EXISTS device_seat_id;

DROP INDEX IF EXISTS idx_device_seats_revoked;
DROP INDEX IF EXISTS idx_device_seats_expiry;
DROP INDEX IF EXISTS idx_device_seats_license;
DROP TABLE IF EXISTS device_seats;

ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_activation_term_scope_check;
ALTER TABLE licenses DROP COLUMN IF EXISTS activation_term_scope;

ALTER TABLE plans DROP CONSTRAINT IF EXISTS plans_activation_term_scope_check;
ALTER TABLE plans DROP COLUMN IF EXISTS activation_term_scope;
