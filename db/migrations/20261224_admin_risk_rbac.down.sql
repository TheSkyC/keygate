DROP INDEX IF EXISTS idx_users_admin_role;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_admin_role_check;
ALTER TABLE users DROP COLUMN IF EXISTS admin_role;
