-- Delegated risk-center roles for platform administrators.
--
-- users.role keeps its legacy owner/admin/user meaning so existing
-- authentication and ownership checks stay stable. admin_role only
-- grants scoped access to the risk center; it never grants general
-- admin routes or team management.
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_role TEXT NOT NULL DEFAULT '';

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_admin_role_check;
ALTER TABLE users ADD CONSTRAINT users_admin_role_check
    CHECK (admin_role IN ('', 'risk_viewer', 'risk_analyst', 'risk_operator', 'risk_policy_admin'));

CREATE INDEX IF NOT EXISTS idx_users_admin_role
    ON users(admin_role) WHERE admin_role <> '';
