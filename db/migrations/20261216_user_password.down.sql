ALTER TABLE users DROP CONSTRAINT IF EXISTS users_password_hash_length_check;
ALTER TABLE users DROP COLUMN IF EXISTS password_updated_at;
ALTER TABLE users DROP COLUMN IF EXISTS password_hash;
