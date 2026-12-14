-- Optional password credentials coexist with OTP sign-in. Existing users
-- keep an empty hash until they set a password from an authenticated session.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_hash TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS password_updated_at TIMESTAMPTZ;

ALTER TABLE users
    ADD CONSTRAINT users_password_hash_length_check
    CHECK (password_hash = '' OR length(password_hash) BETWEEN 20 AND 255);
