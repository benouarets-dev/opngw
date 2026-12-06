-- PostgreSQL mirror of sqlite/0012_platform_admins.sql (ADR-0150).
-- Platform administrators (M9, PLAN §4.5): any number of platform admins, exactly one super admin.
-- The super admin is always a platform admin as well; rights are checked on platform_admin.
ALTER TABLE users ADD COLUMN platform_admin BIGINT NOT NULL DEFAULT 0 CHECK (platform_admin IN (0, 1));
UPDATE users SET platform_admin = 1 WHERE super_admin = 1;
-- Installations with several super admins keep the oldest one; the others stay platform admins.
UPDATE users SET super_admin = 0
 WHERE super_admin = 1
   AND id <> (SELECT id FROM users WHERE super_admin = 1 ORDER BY created_at, id LIMIT 1);
CREATE UNIQUE INDEX users_single_super_admin ON users (super_admin) WHERE super_admin = 1;
